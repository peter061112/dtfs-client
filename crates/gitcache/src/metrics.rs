//! Prometheus textfile metrics for the mirror service.
//!
//! Written atomically to `metrics_file` on the 10s tick; node_exporter's
//! textfile collector (or an operator) can scrape it without the daemon
//! exposing a listener of its own.

use crate::state::{branch_state, repo_state, Daemon};
use crate::util::now_secs;
use std::fmt::Write as _;

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub fn write(daemon: &Daemon) {
    let Some(path) = &daemon.cfg.metrics_file else {
        return;
    };
    let text = render(daemon);
    let _ = crate::util::write_atomic(path, text.as_bytes());
}

pub fn render(daemon: &Daemon) -> String {
    let now = now_secs();
    let mut out = String::new();
    let _ = writeln!(out, "# HELP dtfs_gitcached_ready Mirror service liveness.");
    let _ = writeln!(out, "# TYPE dtfs_gitcached_ready gauge");
    let _ = writeln!(out, "dtfs_gitcached_ready 1");
    let _ = writeln!(
        out,
        "# HELP dtfs_gitcached_repo_fetch_total Mirror fetches by result."
    );
    let _ = writeln!(out, "# TYPE dtfs_gitcached_repo_fetch_total counter");
    let _ = writeln!(
        out,
        "# TYPE dtfs_gitcached_repo_last_fetch_ok_timestamp_seconds gauge"
    );
    let _ = writeln!(
        out,
        "# TYPE dtfs_gitcached_repo_last_fetch_duration_seconds gauge"
    );
    let _ = writeln!(out, "# TYPE dtfs_gitcached_repo_fetching gauge");
    let _ = writeln!(out, "# TYPE dtfs_gitcached_repo_failures gauge");
    let _ = writeln!(
        out,
        "# TYPE dtfs_gitcached_repo_held_back_refs gauge"
    );
    let _ = writeln!(
        out,
        "# TYPE dtfs_gitcached_repo_backoff_until_timestamp_seconds gauge"
    );
    let _ = writeln!(out, "# TYPE dtfs_gitcached_repo_state gauge");
    let _ = writeln!(out, "# TYPE dtfs_gitcached_branch_state gauge");
    let _ = writeln!(
        out,
        "# TYPE dtfs_gitcached_branch_last_access_timestamp_seconds gauge"
    );
    for rt in &daemon.repos {
        let sh = rt.shared.lock().unwrap();
        let repo = escape_label(&rt.cfg.name);
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_fetch_total{{repo=\"{repo}\",result=\"ok\"}} {}",
            sh.totals.fetch_ok
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_fetch_total{{repo=\"{repo}\",result=\"error\"}} {}",
            sh.totals.fetch_err
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_fetch_total{{repo=\"{repo}\",result=\"skipped_locked\"}} {}",
            sh.totals.fetch_skipped_locked
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_last_fetch_ok_timestamp_seconds{{repo=\"{repo}\"}} {}",
            sh.last_fetch_ok.unwrap_or(0)
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_last_fetch_duration_seconds{{repo=\"{repo}\"}} {:.3}",
            sh.last_fetch_duration_ms.unwrap_or(0) as f64 / 1000.0
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_fetching{{repo=\"{repo}\"}} {}",
            u8::from(sh.fetching)
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_failures{{repo=\"{repo}\"}} {}",
            sh.failures
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_held_back_refs{{repo=\"{repo}\"}} {}",
            sh.held_back.len()
        );
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_backoff_until_timestamp_seconds{{repo=\"{repo}\"}} {}",
            sh.backoff_until.unwrap_or(0)
        );
        let state_value = match repo_state(&rt.cfg, &rt.r, &sh, now) {
            "hot" => 2,
            "warm" => 1,
            _ => 0,
        };
        let _ = writeln!(
            out,
            "dtfs_gitcached_repo_state{{repo=\"{repo}\"}} {state_value}"
        );
        for (name, _) in &sh.snapshot.refs.heads {
            let label = escape_label(name);
            let state_value = match branch_state(&rt.cfg, &rt.r, &sh, name, now) {
                "hot" => 2,
                "warm" => 1,
                _ => 0,
            };
            let _ = writeln!(
                out,
                "dtfs_gitcached_branch_state{{repo=\"{repo}\",branch=\"{label}\"}} {state_value}"
            );
            let _ = writeln!(
                out,
                "dtfs_gitcached_branch_last_access_timestamp_seconds{{repo=\"{repo}\",branch=\"{label}\"}} {}",
                sh.last_access.get(name).copied().unwrap_or(0)
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn label_escaping() {
        assert_eq!(super::escape_label("a\"b\\c"), "a\\\"b\\\\c");
    }
}
