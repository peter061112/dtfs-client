//! GitLab project-member -> local unix group synchronization.
//!
//! Reads project members with the read-only service credential (sent as a
//! PRIVATE-TOKEN header, never argv/logs), maps GitLab usernames onto local
//! accounts, and maintains the per-repo authorization group so the mirror's
//! DAC stays current. Removal only touches members this sync added earlier
//! (state file), so manually added operators are never dropped.

use crate::config::{Config, RepoCfg};
use crate::mirror::parse_credential;
use crate::{bail, Error, Result};
use serde_json::json;
use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

pub const MEMBERS_FILE_ENV: &str = "DTFS_GITCACHE_MEMBERS_FILE";

pub fn project_path(url: &str) -> Result<String> {
    let rest = url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| Error(format!("repo url is not http(s): {url}")))?;
    let (_host, path) = rest
        .split_once('/')
        .ok_or_else(|| Error(format!("repo url has no project path: {url}")))?;
    if path.is_empty() {
        bail!("repo url has empty project path: {url}");
    }
    Ok(path.to_string())
}

fn api_base(cfg: &Config, url: &str) -> Result<String> {
    if let Some(base) = &cfg.gitlab_api_base {
        return Ok(base.trim_end_matches('/').to_string());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| Error(format!("repo url is not http(s): {url}")))?;
    let host = rest
        .split('/')
        .next()
        .ok_or_else(|| Error(format!("repo url has no host: {url}")))?;
    Ok(format!("https://{host}/api/v4"))
}

fn urlencoded_project(path: &str) -> String {
    path.replace('/', "%2F")
}

fn api_token_file<'a>(cfg: &'a Config, repo: &'a RepoCfg) -> Option<std::path::PathBuf> {
    cfg.api_token_file
        .clone()
        .or_else(|| repo.resolve(&cfg.defaults).credential_file)
}

fn read_api_token(cfg: &Config, repo: &RepoCfg) -> Result<String> {
    let path = api_token_file(cfg, repo).ok_or_else(|| {
        Error(format!(
            "repo {}: no credential file for auth-sync (api_token_file/credential_file unset)",
            repo.name
        ))
    })?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| Error(format!("read token file {}: {e}", path.display())))?;
    let (_user, password) = parse_credential(&raw, None)?;
    Ok(password)
}

/// Project members as (username, state). `DTFS_GITCACHE_MEMBERS_FILE` replaces
/// the API call with a JSON array of `{username,state}` objects (test seam).
pub fn fetch_members(cfg: &Config, repo: &RepoCfg) -> Result<Vec<(String, String)>> {
    if let Ok(path) = std::env::var(MEMBERS_FILE_ENV) {
        if !path.is_empty() {
            let raw = std::fs::read_to_string(&path)?;
            let value: serde_json::Value = serde_json::from_str(&raw)?;
            let mut members = Vec::new();
            for entry in value.as_array().cloned().unwrap_or_default() {
                let username = entry
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let state = entry
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("active")
                    .to_string();
                if !username.is_empty() {
                    members.push((username, state));
                }
            }
            return Ok(members);
        }
    }
    let path = project_path(&repo.url)?;
    let base = api_base(cfg, &repo.url)?;
    let token = read_api_token(cfg, repo)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| Error(format!("http client: {e}")))?;
    let mut members = Vec::new();
    let mut page = 1u32;
    loop {
        let url = format!(
            "{base}/projects/{}/members/all?per_page=100&page={page}",
            urlencoded_project(&path)
        );
        let response = client
            .get(&url)
            .header("PRIVATE-TOKEN", &token)
            .send()
            .map_err(|e| Error(format!("auth-sync GET {url}: {e}")))?;
        if !response.status().is_success() {
            bail!(
                "auth-sync GET {url}: HTTP {} (does the credential have API read access?)",
                response.status()
            );
        }
        let text = response
            .text()
            .map_err(|e| Error(format!("auth-sync read members body: {e}")))?;
        let batch: Vec<serde_json::Value> = serde_json::from_str(&text)
            .map_err(|e| Error(format!("auth-sync decode members: {e}")))?;
        if batch.is_empty() {
            break;
        }
        for entry in &batch {
            let username = entry
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let state = entry
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("active");
            if !username.is_empty() {
                members.push((username.to_string(), state.to_string()));
            }
        }
        if batch.len() < 100 {
            break;
        }
        page += 1;
        if page > 200 {
            bail!("auth-sync pagination runaway for {path}");
        }
    }
    Ok(members)
}

fn parse_colon_file(path: &str, field: usize) -> Result<BTreeSet<String>> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) => bail!("read {path}: {e}"),
    };
    let mut out = BTreeSet::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if let Some(value) = parts.get(field) {
            if !value.is_empty() {
                out.insert(value.to_string());
            }
        }
    }
    Ok(out)
}

pub fn local_users() -> Result<BTreeSet<String>> {
    parse_colon_file("/etc/passwd", 0)
}

pub fn group_members(group: &str) -> Result<BTreeSet<String>> {
    let content = match std::fs::read_to_string("/etc/group") {
        Ok(content) => content,
        Err(e) => bail!("read /etc/group: {e}"),
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.first() == Some(&group) {
            return Ok(parts
                .get(3)
                .map(|list| {
                    list.split(',')
                        .filter(|m| !m.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default());
        }
    }
    bail!("unix group {group:?} does not exist (create it before starting auth-sync)")
}

fn gpasswd(action: &str, user: &str, group: &str) -> Result<()> {
    let status = Command::new("gpasswd")
        .arg(action)
        .arg(user)
        .arg(group)
        .status()
        .map_err(|e| Error(format!("spawn gpasswd: {e}")))?;
    if !status.success() {
        bail!("gpasswd {action} {user} {group} failed with {status}");
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct ManagedState {
    managed: Vec<String>,
}

fn state_file(cfg: &Config, repo: &str) -> std::path::PathBuf {
    cfg.state_dir.join("auth").join(format!("{repo}.managed.json"))
}

/// Synchronize one repo's authorization group. Returns a JSON report.
pub fn sync_repo(cfg: &Config, repo: &RepoCfg, dry_run: bool) -> Result<serde_json::Value> {
    let group = repo
        .group
        .as_ref()
        .ok_or_else(|| Error(format!("repo {}: no group configured", repo.name)))?;
    let members = fetch_members(cfg, repo)?;
    let active: BTreeSet<String> = members
        .iter()
        .filter(|(_, state)| state == "active" || state.is_empty())
        .map(|(username, _)| username.clone())
        .collect();
    let local = local_users()?;
    let mapped: BTreeSet<String> = active.intersection(&local).cloned().collect();
    let unmapped: BTreeSet<String> = active.difference(&local).cloned().collect();
    let current = group_members(group)?;

    let state_path = state_file(cfg, &repo.name);
    let managed_prev: BTreeSet<String> = std::fs::read(&state_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ManagedState>(&bytes).ok())
        .map(|state| state.managed.into_iter().collect())
        .unwrap_or_default();

    let to_add: BTreeSet<String> = mapped.difference(&current).cloned().collect();
    let to_remove: BTreeSet<String> = managed_prev
        .intersection(&current)
        .filter(|user| !mapped.contains(*user))
        .cloned()
        .collect();

    if !dry_run {
        for user in &to_add {
            gpasswd("-a", user, group)?;
        }
        for user in &to_remove {
            gpasswd("-d", user, group)?;
        }
        let managed = ManagedState {
            managed: mapped.iter().cloned().collect(),
        };
        crate::util::write_atomic(
            &state_path,
            serde_json::to_vec_pretty(&managed)?.as_slice(),
        )?;
    }
    Ok(json!({
        "ok": true,
        "repo": repo.name,
        "group": group,
        "dry_run": dry_run,
        "members_active": active.len(),
        "mapped": mapped.into_iter().collect::<Vec<_>>(),
        "unmapped": unmapped.into_iter().collect::<Vec<_>>(),
        "added": to_add.into_iter().collect::<Vec<_>>(),
        "removed": to_remove.into_iter().collect::<Vec<_>>(),
        "group_members_after": if dry_run { current.into_iter().collect::<Vec<_>>() } else { group_members(group)?.into_iter().collect() },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_path_from_url() {
        assert_eq!(
            project_path("https://git.example.com/org/demo.git").unwrap(),
            "sre/demo"
        );
        assert_eq!(
            project_path("https://git.example.com/org/demo").unwrap(),
            "sre/demo"
        );
        assert!(project_path("file:///tmp/x.git").is_err());
    }

    #[test]
    fn urlencoding() {
        assert_eq!(urlencoded_project("sre/demo"), "sre%2Fdemo");
    }

    #[test]
    fn api_base_derivation() {
        let cfg = Config {
            cache_root: "/m".into(),
            state_dir: "/s".into(),
            socket: "/sock".into(),
            metrics_file: None,
            gitlab_api_base: None,
            api_token_file: None,
            defaults: Default::default(),
            repos: vec![],
        };
        assert_eq!(
            api_base(&cfg, "https://git.example.com/org/demo.git").unwrap(),
            "https://git.example.com/api/v4"
        );
    }
}
