#include "include/process.h"
#include "include/snapshot.h"

#define GLOBAL_TASK_RING_SIZE (16 * 1024 * 1024)

struct global_work {
    struct process_record rec;
    struct process_stats seed;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct global_work);
} global_work_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, GLOBAL_TASK_RING_SIZE);
} global_task_ring SEC(".maps");

const volatile __u64 agent_pid_ns = 0;
__u64 snapshot_cookie = 0;
__u64 snapshot_dropped = 0;

int bpf_iter_task_new(struct bpf_iter_task *it, struct task_struct *task,
                      unsigned int flags) __ksym;
struct task_struct *bpf_iter_task_next(struct bpf_iter_task *it) __ksym;
void bpf_iter_task_destroy(struct bpf_iter_task *it) __ksym;
void bpf_rcu_read_lock(void) __ksym;
void bpf_rcu_read_unlock(void) __ksym;
struct task_struct *bpf_task_acquire(struct task_struct *p) __ksym;
void bpf_task_release(struct task_struct *p) __ksym;

static __always_inline __u32 pid_in_agent_ns(struct task_struct *task) {
    struct pid *pid_ptr = BPF_CORE_READ(task, thread_pid);
    unsigned int level = BPF_CORE_READ(pid_ptr, level);
    for (int i = 0; i < 8; i++) {
        if (i > level)
            break;
        struct upid up = {};
        bpf_probe_read_kernel(&up, sizeof(up), &pid_ptr->numbers[i]);
        if (up.ns && BPF_CORE_READ(up.ns, ns.inum) == agent_pid_ns)
            return up.nr;
    }
    return 0;
}

static __always_inline void read_exited(struct signal_struct *sig, struct thread_counters *c) {
    c->utime = BPF_CORE_READ(sig, utime);
    c->stime = BPF_CORE_READ(sig, stime);
    c->runtime = BPF_CORE_READ(sig, sum_sched_runtime);
    c->nvcsw = BPF_CORE_READ(sig, nvcsw);
    c->nivcsw = BPF_CORE_READ(sig, nivcsw);
    c->min_flt = BPF_CORE_READ(sig, min_flt);
    c->maj_flt = BPF_CORE_READ(sig, maj_flt);
    c->rchar = BPF_CORE_READ(sig, ioac.rchar);
    c->wchar = BPF_CORE_READ(sig, ioac.wchar);
    c->syscr = BPF_CORE_READ(sig, ioac.syscr);
    c->syscw = BPF_CORE_READ(sig, ioac.syscw);
    c->read_bytes = BPF_CORE_READ(sig, ioac.read_bytes);
    c->write_bytes = BPF_CORE_READ(sig, ioac.write_bytes);
}

static __always_inline void add_live_thread(struct task_struct *th, struct thread_counters *c) {
    c->utime += BPF_CORE_READ(th, utime);
    c->stime += BPF_CORE_READ(th, stime);
    c->runtime += BPF_CORE_READ(th, se.sum_exec_runtime);
    c->nvcsw += BPF_CORE_READ(th, nvcsw);
    c->nivcsw += BPF_CORE_READ(th, nivcsw);
    c->min_flt += BPF_CORE_READ(th, min_flt);
    c->maj_flt += BPF_CORE_READ(th, maj_flt);
    c->rchar += BPF_CORE_READ(th, ioac.rchar);
    c->wchar += BPF_CORE_READ(th, ioac.wchar);
    c->syscr += BPF_CORE_READ(th, ioac.syscr);
    c->syscw += BPF_CORE_READ(th, ioac.syscw);
    c->read_bytes += BPF_CORE_READ(th, ioac.read_bytes);
    c->write_bytes += BPF_CORE_READ(th, ioac.write_bytes);
}

static __always_inline __u64 rss_pages(struct mm_struct *mm, int idx) {
    __s64 count = 0;
    bpf_probe_read_kernel(&count, sizeof(count), &mm->rss_stat[idx].count);
    return count > 0 ? (__u64)count : 0;
}

SEC("syscall")
int global_task_snapshot(void) {
    if (!snapshot_cookie)
        return 0;

    struct task_struct *pos;
    struct task_struct *th;
    bpf_rcu_read_lock();
    bpf_for_each(task, pos, NULL, BPF_TASK_ITER_ALL_PROCS) {
        if (!pos || (BPF_CORE_READ(pos, flags) & PF_KTHREAD))
            continue;

        if (BPF_CORE_READ(pos, pid) != BPF_CORE_READ(pos, tgid))
            continue;

        struct mm_struct *mm = BPF_CORE_READ(pos, mm);
        struct signal_struct *sig = BPF_CORE_READ(pos, signal);
        if (!mm || !sig)
            continue;

        __u32 zero = 0;
        struct global_work *w = bpf_map_lookup_elem(&global_work_map, &zero);
        if (!w)
            break;

        __builtin_memset(w, 0, sizeof(*w));
        struct process_record *p = &w->rec;
        p->kind = RECORD_PROCESS;
        p->tgid = BPF_CORE_READ(pos, tgid);
        p->ppid = BPF_CORE_READ(pos, real_parent, tgid);
        get_local_tgid(pos, &p->local_pid);
        p->view_pid = pid_in_agent_ns(pos);
        p->start_boottime = BPF_CORE_READ(pos, start_boottime);
        p->exec_id = BPF_CORE_READ(pos, self_exec_id);
        get_mnt_ns_id(pos, &p->mnt_ns);
        get_pid_ns_id(pos, &p->pid_ns);

        struct task_struct *task_ref = bpf_task_acquire(pos);
        if (!task_ref)
            continue;

        read_exited(sig, &p->exited);
        bpf_for_each(task, th, task_ref, BPF_TASK_ITER_PROC_THREADS) {
            if (th)
                add_live_thread(th, &p->exited);
        }
        bpf_task_release(task_ref);

        p->rss_file = rss_pages(mm, MM_FILEPAGES);
        p->rss_anon = rss_pages(mm, MM_ANONPAGES);
        p->rss_shmem = rss_pages(mm, MM_SHMEMPAGES);
        p->swap = rss_pages(mm, MM_SWAPENTS);
        p->hiwater_rss = BPF_CORE_READ(mm, hiwater_rss);
        p->total_vm = BPF_CORE_READ(mm, total_vm);
        p->hiwater_vm = BPF_CORE_READ(mm, hiwater_vm);
        p->threads = BPF_CORE_READ(sig, nr_threads);
        p->state = BPF_CORE_READ(pos, __state);
        p->exit_state = BPF_CORE_READ(pos, exit_state);
        p->static_prio = BPF_CORE_READ(pos, static_prio);
        p->policy = BPF_CORE_READ(pos, policy);
        p->rt_priority = BPF_CORE_READ(pos, rt_priority);
        p->uid = BPF_CORE_READ(pos, real_cred, uid.val);
        BPF_CORE_READ_STR_INTO(&p->comm, pos, comm);

        const char *cgroup = BPF_CORE_READ(pos, cgroups, dfl_cgrp, kn, name);
        if (cgroup)
            bpf_probe_read_kernel_str(p->cgroup, sizeof(p->cgroup), cgroup);

        if (bpf_ringbuf_output(&global_task_ring, p, sizeof(*p), 0))
            __sync_fetch_and_add(&snapshot_dropped, 1);

        struct process_stats *ps = &w->seed;
        ps->global_pid = p->tgid;
        ps->local_pid = p->local_pid;
        fill_process_namespaces(pos, ps);
        insert_process_stats(p->tgid, ps, BPF_NOEXIST);
    }
    bpf_rcu_read_unlock();
    return 0;
}
