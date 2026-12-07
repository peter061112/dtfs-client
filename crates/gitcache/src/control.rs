//! Unix-domain control protocol between `dtfs-git` and `dtfs-gitcached`.
//!
//! One newline-delimited JSON request per connection, one JSON reply. The
//! socket lives on the cache node only; it carries no credentials.

use crate::state::Daemon;
use crate::util::now_secs;
use crate::{Error, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Deserialize)]
pub struct Request {
    pub op: String,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub force: Option<bool>,
    #[serde(default)]
    pub wait: Option<bool>,
    #[serde(default)]
    pub wait_timeout_s: Option<u64>,
}

pub fn serve(socket_path: &Path, daemon: Arc<Daemon>) -> Result<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // A stale socket from a killed daemon is ours to replace.
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| Error(format!("bind {}: {e}", socket_path.display())))?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
    }
    eprintln!(
        "{}",
        json!({
            "ts": now_secs(),
            "event": "ready",
            "socket": socket_path,
            "pid": std::process::id(),
            "version": crate::VERSION,
        })
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let daemon = daemon.clone();
                std::thread::spawn(move || {
                    if let Err(err) = handle_conn(stream, daemon) {
                        eprintln!(
                            "{}",
                            json!({"ts": now_secs(), "event": "control_error", "error": err.0})
                        );
                    }
                });
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    json!({"ts": now_secs(), "event": "accept_error", "error": err.to_string()})
                );
            }
        }
    }
    Ok(())
}

fn handle_conn(stream: UnixStream, daemon: Arc<Daemon>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| Error(format!("read request: {e}")))?;
    if line.len() > 1_048_576 {
        return write_reply(stream, &json!({"ok": false, "error": "request too large"}));
    }
    let request: Request = match serde_json::from_str(&line) {
        Ok(request) => request,
        Err(err) => {
            return write_reply(stream, &json!({"ok": false, "error": format!("bad request: {err}")}))
        }
    };
    let reply = dispatch(&daemon, request);
    write_reply(stream, &reply)
}

fn dispatch(daemon: &Daemon, request: Request) -> Value {
    match request.op.as_str() {
        "status" => match &request.repo {
            None => daemon.status_json(),
            Some(name) => match daemon.repo(name) {
                Ok(_) => {
                    let mut status = daemon.status_json();
                    if let Some(repos) = status.get_mut("repos").and_then(|v| v.as_array_mut()) {
                        repos.retain(|r| r.get("name").and_then(|n| n.as_str()) == Some(name));
                    }
                    status
                }
                Err(err) => json!({"ok": false, "error": err.0}),
            },
        },
        "touch" | "warm" => {
            let repo = match &request.repo {
                Some(repo) => repo.clone(),
                None => return json!({"ok": false, "error": "touch requires repo"}),
            };
            let force = request.force.unwrap_or(request.op == "warm");
            let wait = request.wait.unwrap_or(false);
            let timeout = Duration::from_secs(request.wait_timeout_s.unwrap_or(900));
            match daemon.touch(&repo, request.branch.as_deref(), force, wait, timeout) {
                Ok(reply) => reply,
                Err(err) => json!({"ok": false, "error": err.0}),
            }
        }
        "ping" => json!({"ok": true, "pong": now_secs(), "version": crate::VERSION}),
        other => json!({"ok": false, "error": format!("unknown op {other:?}")}),
    }
}

fn write_reply(mut stream: UnixStream, reply: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(reply)?;
    bytes.push(b'\n');
    stream
        .write_all(&bytes)
        .and_then(|_| stream.flush())
        .map_err(|e| Error(format!("write reply: {e}")))
}

/// Send one request and return the decoded reply; `read_timeout` bounds the
/// wait for the daemon's answer (fetches can hold a reply for minutes).
pub fn call(socket_path: &Path, request: &Value, read_timeout: Duration) -> Result<Value> {
    let stream = UnixStream::connect(socket_path).map_err(|e| {
        Error(format!(
            "connect {}: {e} (is dtfs-gitcached running?)",
            socket_path.display()
        ))
    })?;
    let secs = read_timeout.as_secs().max(1);
    let timeval = libc::timeval {
        tv_sec: secs as libc::time_t,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            std::os::unix::io::AsRawFd::as_raw_fd(&stream),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &timeval as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let mut payload = serde_json::to_vec(request)?;
    payload.push(b'\n');
    let mut writer = stream
        .try_clone()
        .map_err(|e| Error(format!("clone socket: {e}")))?;
    writer
        .write_all(&payload)
        .map_err(|e| Error(format!("send request: {e}")))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| Error(format!("read reply: {e}")))?;
    let reply: Value = serde_json::from_str(&line)
        .map_err(|e| Error(format!("bad reply {line:?}: {e}")))?;
    Ok(reply)
}

pub fn touch_request(
    repo: &str,
    branch: Option<&str>,
    force: bool,
    wait: bool,
    wait_timeout_s: u64,
) -> Value {
    let mut request = json!({
        "op": if force { "warm" } else { "touch" },
        "repo": repo,
        "force": force,
        "wait": wait,
        "wait_timeout_s": wait_timeout_s,
    });
    if let Some(branch) = branch {
        if let Some(map) = request.as_object_mut() {
            map.insert("branch".to_string(), Value::String(branch.to_string()));
        }
    }
    request
}

pub fn status_request(repo: Option<&str>) -> Value {
    match repo {
        Some(repo) => json!({"op": "status", "repo": repo}),
        None => json!({"op": "status"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_request_shape() {
        let req = touch_request("demo", Some("main"), false, true, 30);
        assert_eq!(req["op"], "touch");
        assert_eq!(req["repo"], "demo");
        assert_eq!(req["branch"], "main");
        assert_eq!(req["wait"], true);
        let req = touch_request("demo", None, true, true, 30);
        assert_eq!(req["op"], "warm");
        assert!(req.get("branch").is_none());
    }

    #[test]
    fn request_parses_with_defaults() {
        let req: Request = serde_json::from_str(r#"{"op":"status"}"#).unwrap();
        assert_eq!(req.op, "status");
        assert!(req.repo.is_none());
        assert!(req.wait.is_none());
    }
}
