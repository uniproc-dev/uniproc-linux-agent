use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use serde_json::Value;

pub const API_VERSION: &str = "v1.44";
const SOCKET: &str = "/var/run/docker.sock";
pub const PROXY_SOCKET: &str = "/run/guest-services/docker.proxy.sock";
const POLL_EVERY: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_RESPONSE: usize = 16 * 1024 * 1024;

/// A running container and the daemon's inspect answer for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Container {
    pub id: String,
    pub raw_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Summary {
    names: Vec<String>,
    image: String,
    image_id: String,
    state: String,
    status: String,
    labels: BTreeMap<String, String>,
}

impl Summary {
    fn of(item: &Value) -> Self {
        let text = |key: &str| {
            item.get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let mut names: Vec<String> = item
            .get("Names")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|name| name.as_str().map(str::to_owned))
            .collect();
        names.sort();
        let labels = item
            .get("Labels")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| value.as_str().map(|value| (key.clone(), value.to_owned())))
            .collect();
        Self {
            names,
            image: text("Image"),
            image_id: text("ImageID"),
            state: text("State"),
            status: text("Status"),
            labels,
        }
    }
}

struct Cached {
    summary: Summary,
    container: Container,
}

fn list_path() -> String {
    format!("/{API_VERSION}/containers/json")
}

fn inspect_path(id: &str) -> String {
    format!("/{API_VERSION}/containers/{id}/json")
}

/// Metadata is the only thing Docker is asked for: the running list and one
/// container's inspect. Metrics never come from Docker (`/stats` and any other
/// endpoint are refused before a socket is opened).
fn allowed_path(path: &str) -> bool {
    if path == list_path() {
        return true;
    }
    let Some(id) = path
        .strip_prefix(&format!("/{API_VERSION}/containers/"))
        .and_then(|rest| rest.strip_suffix("/json"))
    else {
        return false;
    };
    !id.is_empty() && !id.contains('/')
}

fn socket_path_from(
    override_path: Option<&OsStr>,
    default_exists: bool,
    proxy_exists: bool,
) -> PathBuf {
    if let Some(path) = override_path.filter(|path| !path.is_empty()) {
        return PathBuf::from(path);
    }
    if default_exists || !proxy_exists {
        return PathBuf::from(SOCKET);
    }
    PathBuf::from(PROXY_SOCKET)
}

fn socket_path() -> PathBuf {
    socket_path_from(
        std::env::var_os("UNIPROC_DOCKER_SOCKET").as_deref(),
        Path::new(SOCKET).exists(),
        Path::new(PROXY_SOCKET).exists(),
    )
}

/// The running containers, as a thread of its own last heard from the daemon.
#[derive(Clone, Default)]
pub struct Docker {
    containers: Arc<Mutex<Arc<Vec<Container>>>>,
}

impl Docker {
    /// Polls the daemon every few seconds on a thread named `docker`.
    pub fn start() -> Self {
        let docker = Self::default();
        let shared = docker.containers.clone();
        let spawned = std::thread::Builder::new()
            .name("docker".into())
            .spawn(move || {
                let mut known = HashMap::new();
                loop {
                    let containers = poll_shared(&socket_path(), &mut known);
                    *shared.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(containers);
                    std::thread::sleep(POLL_EVERY);
                }
            });
        if let Err(e) = spawned {
            tracing::warn!("docker: no thread to poll the daemon: {e}");
        }
        docker
    }

    pub fn containers(&self) -> Arc<Vec<Container>> {
        self.containers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn poll_shared(socket: &Path, known: &mut HashMap<String, Cached>) -> Vec<Container> {
    match poll(socket, known) {
        Ok(()) => {
            let mut containers: Vec<Container> = known
                .values()
                .map(|cached| cached.container.clone())
                .collect();
            containers.sort_by(|left, right| left.id.cmp(&right.id));
            containers
        }
        Err(_) => {
            known.clear();
            Vec::new()
        }
    }
}

/// Lists the running containers and inspects only new ones or ones whose list
/// summary (names, image, state, status, labels) changed since the last poll.
/// A failed inspect leaves the other containers alone and is retried next poll.
fn poll(socket: &Path, known: &mut HashMap<String, Cached>) -> anyhow::Result<()> {
    let list: Value = serde_json::from_str(&get(socket, &list_path())?)?;
    let array = list
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("docker list answer is not an array"))?;

    let mut summaries: HashMap<String, Summary> = HashMap::new();
    let mut order = Vec::new();
    for item in array {
        let Some(id) = item
            .get("Id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        if !summaries.contains_key(id) {
            order.push(id.to_owned());
        }
        summaries.insert(id.to_owned(), Summary::of(item));
    }

    known.retain(|id, _| summaries.contains_key(id));
    for id in &order {
        let summary = &summaries[id];
        if known
            .get(id)
            .is_some_and(|cached| &cached.summary == summary)
        {
            continue;
        }
        let Ok(raw_json) = get(socket, &inspect_path(id)) else {
            continue;
        };
        known.insert(
            id.clone(),
            Cached {
                summary: summary.clone(),
                container: Container {
                    id: id.clone(),
                    raw_json,
                },
            },
        );
    }
    Ok(())
}

/// One HTTP/1.0 GET over the daemon's socket, so the answer is never chunked
/// by a daemon that honours the version; a chunked one is decoded anyway.
fn get(socket: &Path, path: &str) -> anyhow::Result<String> {
    if !allowed_path(path) {
        anyhow::bail!("docker api path is not allowed: {path}");
    }

    let deadline = Instant::now() + DEADLINE;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(format!("GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").as_bytes())?;

    let mut response = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        if response.len() > MAX_RESPONSE {
            anyhow::bail!("docker answer larger than {MAX_RESPONSE} bytes");
        }
        if Instant::now() > deadline {
            anyhow::bail!("docker did not answer within {DEADLINE:?}");
        }
    }
    body(&response)
}

fn body(response: &[u8]) -> anyhow::Result<String> {
    let split_at = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("docker answer has no header end"))?;
    let (head, body) = response.split_at(split_at + 4);
    let head = std::str::from_utf8(head)?;
    let status = head.lines().next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        anyhow::bail!("docker api error: {status}");
    }
    let chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    Ok(String::from_utf8(body)?)
}

fn dechunk(mut body: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("chunk size line never ends"))?;
        let size_line = std::str::from_utf8(&body[..line_end])?;
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            anyhow::bail!("chunk cut short");
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

/// The 64-hex container id in a cgroup's last component, as docker names it
/// under either cgroup driver: `docker-<id>.scope` or `<id>`.
pub fn container_id(cgroup_leaf: &str) -> Option<&str> {
    cgroup_leaf
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|part| part.len() == 64)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::net::UnixListener, path::PathBuf};

    use super::*;

    const ID: &str = "4f1c0d2a9b8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a";
    const OTHER_ID: &str = "1f2e3d4c5b6a7988776655443322110ffeeddccbbaa99887766554433221100aa";

    fn ok_json(body: &str) -> String {
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn status_json(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.0 {status}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn list_item(id: &str, name: &str, status: &str, image: &str, labels: &str) -> String {
        format!(
            r#"{{"Id":"{id}","Names":["{name}"],"Image":"{image}","State":"running","Status":"{status}","Labels":{labels}}}"#
        )
    }

    fn list_response(items: &[String]) -> String {
        ok_json(&format!("[{}]", items.join(",")))
    }

    fn script(items: Vec<(String, String)>) -> Vec<(String, String)> {
        items
    }

    #[test]
    fn a_container_id_comes_out_of_either_cgroup_driver() {
        assert_eq!(container_id(&format!("docker-{ID}.scope")), Some(ID));
        assert_eq!(container_id(ID), Some(ID));
        assert_eq!(container_id("init.scope"), None);
        assert_eq!(container_id("user@1000.service"), None);
    }

    #[test]
    fn a_chunked_answer_is_decoded() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n[{\"I\r\n9;x=y\r\nd\":\"abc\"}\r\n1\r\n]\r\n0\r\n\r\n";
        assert_eq!(body(response).unwrap(), r#"[{"Id":"abc"}]"#);
    }

    #[test]
    fn a_plain_answer_and_an_error_status() {
        assert_eq!(body(b"HTTP/1.0 200 OK\r\n\r\n[]").unwrap(), "[]");
        assert!(body(b"HTTP/1.1 404 Not Found\r\n\r\n{}").is_err());
        assert!(body(b"garbage").is_err());
    }

    #[test]
    fn docker_socket_env_wins_and_proxy_socket_is_a_fallback() {
        assert_eq!(
            socket_path_from(Some(OsStr::new("/custom.sock")), true, true),
            PathBuf::from("/custom.sock")
        );
        assert_eq!(
            socket_path_from(Some(OsStr::new("")), true, true),
            PathBuf::from(SOCKET)
        );
        assert_eq!(socket_path_from(None, true, true), PathBuf::from(SOCKET));
        assert_eq!(
            socket_path_from(None, false, true),
            PathBuf::from(PROXY_SOCKET)
        );
        assert_eq!(socket_path_from(None, false, false), PathBuf::from(SOCKET));
    }

    #[test]
    fn only_list_and_inspect_paths_are_allowed_and_stats_is_refused() {
        assert!(allowed_path(&list_path()));
        assert!(allowed_path(&inspect_path(ID)));
        assert!(!list_path().contains("/stats"));
        assert!(!inspect_path(ID).contains("/stats"));

        for path in [
            format!("/{API_VERSION}/containers/{ID}/stats"),
            format!("/{API_VERSION}/containers/stats"),
            "/_ping".to_string(),
            format!("/{API_VERSION}/events"),
            format!("/{API_VERSION}/containers//json"),
            format!("/{API_VERSION}/containers/a/b/json"),
            format!("/{API_VERSION}/containers/{ID}/json/extra"),
            "/containers/json".to_string(),
        ] {
            assert!(!allowed_path(&path), "{path} must be refused");
            let err = get(Path::new("/nonexistent-docker.sock"), &path).unwrap_err();
            assert!(err.to_string().contains("not allowed"), "{err}");
        }
    }

    fn serve_script(
        socket: &Path,
        answers: Vec<(String, String)>,
    ) -> std::thread::JoinHandle<Vec<String>> {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let mut paths = Vec::new();
            for (expected, answer) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut byte = [0u8];
                while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
                    request.push(byte[0]);
                }
                let request = String::from_utf8(request).unwrap();
                let line = request.lines().next().unwrap_or_default();
                assert_eq!(
                    line,
                    format!("GET {expected} HTTP/1.0"),
                    "unexpected request"
                );
                stream.write_all(answer.as_bytes()).unwrap();
                paths.push(expected);
            }
            paths
        })
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ula-docker-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn running_containers_are_inspected_once_for_an_unchanged_summary() {
        let dir = scratch();
        let socket = dir.join("docker.sock");
        let list = list_response(&[list_item(ID, "/web", "Up 10 seconds", "nginx:1", "{}")]);
        let inspect =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n".to_string();
        let server = serve_script(
            &socket,
            script(vec![
                (list_path(), list.clone()),
                (inspect_path(ID), inspect),
                (list_path(), list.clone()),
                (list_path(), list),
            ]),
        );

        let mut known = HashMap::new();
        poll(&socket, &mut known).unwrap();
        assert_eq!(known[ID].container.raw_json, "{}");
        poll(&socket, &mut known).unwrap();
        poll(&socket, &mut known).unwrap();
        let paths = server.join().unwrap();
        assert_eq!(
            paths.len(),
            4,
            "three list polls with one inspect on the first poll only"
        );
        assert!(
            paths
                .iter()
                .all(|path| allowed_path(path) && !path.contains("/stats"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn summary_changes_reinspect_and_removed_containers_are_dropped() {
        let dir = scratch();
        let socket = dir.join("docker.sock");
        let base = list_item(ID, "/web", "Up 10 seconds", "nginx:1", r#"{"a":"1"}"#);

        let first_inspect = r#"{"Name":"/web","State":{"Status":"running"}}"#;
        let mut steps = vec![
            (list_path(), list_response(std::slice::from_ref(&base))),
            (inspect_path(ID), ok_json(first_inspect)),
            (list_path(), list_response(&[base])),
        ];

        let variants = [
            list_item(ID, "/renamed", "Up 10 seconds", "nginx:1", r#"{"a":"1"}"#),
            list_item(
                ID,
                "/renamed",
                "Up 10 seconds (healthy)",
                "nginx:1",
                r#"{"a":"1"}"#,
            ),
            list_item(
                ID,
                "/renamed",
                "Up 10 seconds (healthy)",
                "nginx:2",
                r#"{"a":"1"}"#,
            ),
            list_item(
                ID,
                "/renamed",
                "Up 10 seconds (healthy)",
                "nginx:2",
                r#"{"a":"2"}"#,
            ),
        ];
        let mut expected_raws = Vec::new();
        for (at, variant) in variants.iter().enumerate() {
            let raw = format!(r#"{{"Name":"variant-{at}"}}"#);
            steps.push((list_path(), list_response(std::slice::from_ref(variant))));
            steps.push((inspect_path(ID), ok_json(&raw)));
            expected_raws.push(raw);
        }

        steps.push((list_path(), ok_json("[]")));
        steps.push((
            list_path(),
            list_response(std::slice::from_ref(&variants[3])),
        ));
        let readded = r#"{"Name":"/renamed-again","State":{"Status":"running"}}"#;
        steps.push((inspect_path(ID), ok_json(readded)));

        let total_requests = steps.len();
        let server = serve_script(&socket, steps);
        let mut known = HashMap::new();
        poll(&socket, &mut known).unwrap();
        assert_eq!(known[ID].container.raw_json, first_inspect);
        poll(&socket, &mut known).unwrap();
        assert_eq!(known[ID].container.raw_json, first_inspect);

        for expected in expected_raws {
            poll(&socket, &mut known).unwrap();
            assert_eq!(
                known[ID].container.raw_json, expected,
                "changed summary must replace stale raw_json"
            );
        }

        poll(&socket, &mut known).unwrap();
        assert!(known.is_empty(), "a removed container leaves the cache");

        poll(&socket, &mut known).unwrap();
        assert_eq!(
            known[ID].container.raw_json, readded,
            "a re-added container is inspected afresh"
        );

        let paths = server.join().unwrap();
        assert_eq!(paths.len(), total_requests);
        assert!(
            paths
                .iter()
                .all(|path| allowed_path(path) && !path.contains("/stats"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_failed_inspect_keeps_the_others_and_is_retried_next_poll() {
        let dir = scratch();
        let socket = dir.join("docker.sock");
        let list = list_response(&[
            list_item(ID, "/a", "Up 1 second", "a:1", "{}"),
            list_item(OTHER_ID, "/b", "Up 1 second", "b:1", "{}"),
        ]);
        let server = serve_script(
            &socket,
            script(vec![
                (list_path(), list.clone()),
                (
                    inspect_path(ID),
                    status_json("500 Internal Server Error", "{}"),
                ),
                (inspect_path(OTHER_ID), ok_json(r#"{"Name":"/b"}"#)),
                (list_path(), list.clone()),
                (inspect_path(ID), ok_json(r#"{"Name":"/a"}"#)),
                (list_path(), list),
            ]),
        );

        let mut known = HashMap::new();
        poll(&socket, &mut known).unwrap();
        assert_eq!(known.len(), 1);
        assert!(
            known.contains_key(OTHER_ID),
            "one failed inspect must not lose other containers"
        );

        poll(&socket, &mut known).unwrap();
        assert_eq!(known.len(), 2);

        poll(&socket, &mut known).unwrap();
        assert_eq!(known.len(), 2);
        let paths = server.join().unwrap();
        assert_eq!(paths.len(), 6);
        assert!(
            paths
                .iter()
                .all(|path| allowed_path(path) && !path.contains("/stats"))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_broken_daemon_clears_the_cache_and_recovers_without_panicking() {
        let dir = scratch();
        let socket = dir.join("docker.sock");
        let mut known = HashMap::new();
        assert!(poll_shared(&socket, &mut known).is_empty());

        let list = list_response(&[list_item(ID, "/web", "Up 1 second", "nginx:1", "{}")]);
        let server = serve_script(
            &socket,
            script(vec![
                (list_path(), list.clone()),
                (inspect_path(ID), ok_json(r#"{"Name":"/web"}"#)),
                (list_path(), ok_json("{}")),
            ]),
        );
        assert_eq!(poll_shared(&socket, &mut known).len(), 1);
        assert!(
            poll_shared(&socket, &mut known).is_empty(),
            "a non-array list is an error, not containers"
        );
        assert!(
            known.is_empty(),
            "a daemon failure clears stale cached containers"
        );
        server.join().unwrap();
        assert!(poll_shared(&socket, &mut known).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_silent_daemon_times_out() {
        let dir = scratch();
        let socket = dir.join("docker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let hold = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            std::thread::sleep(IO_TIMEOUT + Duration::from_millis(500));
            drop(stream);
        });
        let started = Instant::now();
        assert!(get(&socket, &list_path()).is_err());
        assert!(started.elapsed() < IO_TIMEOUT + Duration::from_millis(400));
        hold.join().unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
