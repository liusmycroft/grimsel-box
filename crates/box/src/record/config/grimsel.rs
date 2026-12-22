//! Remote `grimsel` (`[grimsel]` / `[pdp]`) configuration and runtime environment overrides.
//!
//! Only non-sensitive declarative settings live in [`GrimselConfig`] (and therefore in `Record`);
//! bearer tokens, delegation tokens, and per-invocation overrides stay strictly in memory on
//! [`ResolvedGrimselConfig`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::ConfigError;

/// Default environment variable carrying the scoped PDP bearer token.
pub(crate) const DEFAULT_TOKEN_ENV: &str = "GRIMSEL_SCOPED_TOKEN";
/// Default environment variable carrying the chained-HMAC delegation token.
pub(crate) const DEFAULT_DELEGATION_ENV: &str = "GRIMSEL_DELEGATION_TOKEN";
/// Default environment variable carrying the task identifier.
pub(crate) const DEFAULT_TASK_ID_ENV: &str = "GRIMSEL_TASK_ID";
/// Default environment variable carrying the orchestrator conversation ID.
pub(crate) const DEFAULT_CONVERSATION_ID_ENV: &str = "OPENHANDS_CONVERSATION_ID";
/// Default heartbeat interval in seconds.
pub(crate) const DEFAULT_HEARTBEAT_INTERVAL_SECS: u64 = 15;
/// Default per-request HTTP timeout in seconds.
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 5;
/// Default group / resource scope when neither environment nor TOML sets `group_id`.
pub(crate) const DEFAULT_GROUP_ID: &str = "default";

/// Non-sensitive declarative `[grimsel]` (or `[pdp]` alias) settings stored in
/// `box.toml` and `Record`.
///
/// Secrets (`auth_token`, `delegation_token`) are never stored here; only environment variable
/// *names* (`token_env`, `delegation_env`) may be persisted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrimselConfig {
    /// Base HTTP(S) URL of the remote `grimsel` server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) url: Option<String>,
    /// Agent principal identifier (`Box::Agent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_id: Option<String>,
    /// Policy group / resource identifier (`Box::Resource`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) group_id: Option<String>,
    /// Environment variable name holding the scoped PDP bearer token (default: `GRIMSEL_SCOPED_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_env: Option<String>,
    /// Environment variable name holding the delegation token (default: `GRIMSEL_DELEGATION_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) delegation_env: Option<String>,
    /// Environment variable name holding the task identifier (default: `GRIMSEL_TASK_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) task_id_env: Option<String>,
    /// Environment variable name holding the conversation ID (default: `OPENHANDS_CONVERSATION_ID`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) conversation_id_env: Option<String>,
    /// Heartbeat interval in seconds (default: `15`; must be `> 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) heartbeat_interval_secs: Option<u64>,
    /// Per-request HTTP timeout in seconds (default: `5`; must be `> 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) timeout_secs: Option<u64>,
    /// Whether permanent record failures surface as errors during pending-queue flushes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) strict_record: Option<bool>,
}

impl GrimselConfig {
    /// Validates static TOML field constraints before environment resolution.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if let Some(url) = &self.url {
            validate_grimsel_url(url)?;
        }
        for (label, value) in [
            ("agent_id", &self.agent_id),
            ("group_id", &self.group_id),
            ("token_env", &self.token_env),
            ("delegation_env", &self.delegation_env),
            ("task_id_env", &self.task_id_env),
            ("conversation_id_env", &self.conversation_id_env),
        ] {
            if let Some(raw) = value
                && raw.trim().is_empty()
            {
                return Err(ConfigError::Contract {
                    reason: format!("`[grimsel] {label}` must not be empty or whitespace"),
                });
            }
        }
        if self.heartbeat_interval_secs == Some(0) {
            return Err(ConfigError::Contract {
                reason: "`[grimsel] heartbeat_interval_secs` must be greater than 0".to_string(),
            });
        }
        if self.timeout_secs == Some(0) {
            return Err(ConfigError::Contract {
                reason: "`[grimsel] timeout_secs` must be greater than 0".to_string(),
            });
        }
        Ok(())
    }
}

/// In-memory resolved remote Grimsel configuration carrying runtime env overrides and tokens.
///
/// Never serialized to disk.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedGrimselConfig {
    remote: policy::RemoteGrimselConfig,
}

impl ResolvedGrimselConfig {
    pub(crate) fn url(&self) -> &str {
        &self.remote.url
    }

    pub(crate) fn agent_id(&self) -> &str {
        &self.remote.agent_id
    }

    pub(crate) fn into_remote_config(self) -> policy::RemoteGrimselConfig {
        self.remote
    }

    #[cfg(test)]
    pub(crate) fn as_remote_config(&self) -> &policy::RemoteGrimselConfig {
        &self.remote
    }
}

/// Resolves `box_dir` for the current run: applies `GRIMSEL_BOX_DIR` > `declared`
/// only when remote Grimsel mode is active; single-machine boxes always keep `declared`.
pub(crate) fn resolve_effective_box_dir_from_env(declared: &Path, remote_active: bool) -> PathBuf {
    resolve_effective_box_dir_with(declared, remote_active, read_env)
}

pub(crate) fn resolve_effective_box_dir_with(
    declared: &Path,
    remote_active: bool,
    env_get: impl Fn(&str) -> Option<String>,
) -> PathBuf {
    if !remote_active {
        return declared.to_path_buf();
    }
    resolve_box_dir_with(declared, env_get)
}

pub(crate) fn resolve_box_dir_with(
    declared: &Path,
    env_get: impl Fn(&str) -> Option<String>,
) -> PathBuf {
    non_empty_env(&env_get, "GRIMSEL_BOX_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| declared.to_path_buf())
}

/// Resolves `[grimsel]` configuration against the current process environment.
pub(crate) fn resolve_from_env(
    declared: Option<&GrimselConfig>,
    fallback_agent_id: &str,
    workload: Option<String>,
) -> Result<Option<ResolvedGrimselConfig>, ConfigError> {
    resolve_with(declared, fallback_agent_id, workload, read_env)
}

/// Resolves `[grimsel]` configuration against a caller-supplied environment lookup function.
///
/// Activates remote mode when `declared.is_some()` OR any of `GRIMSEL_URL`, `DBOX_URL`, or
/// `DBOX_PDP_URL` is set to a non-empty value.
pub(crate) fn resolve_with(
    declared: Option<&GrimselConfig>,
    fallback_agent_id: &str,
    workload: Option<String>,
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<Option<ResolvedGrimselConfig>, ConfigError> {
    let env_url = non_empty_env(&env_get, "GRIMSEL_URL")
        .or_else(|| non_empty_env(&env_get, "DBOX_URL"))
        .or_else(|| non_empty_env(&env_get, "DBOX_PDP_URL"));

    if declared.is_none() && env_url.is_none() {
        return Ok(None);
    }

    let url = env_url
        .or_else(|| {
            declared
                .and_then(|cfg| cfg.url.as_deref())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        })
        .ok_or_else(|| ConfigError::Contract {
            reason:
                "`[grimsel]` requires `url` or one of `GRIMSEL_URL` / `DBOX_URL` / `DBOX_PDP_URL`"
                    .to_string(),
        })?;
    let url = validate_grimsel_url(&url)?;

    let agent_id = non_empty_env(&env_get, "GRIMSEL_AGENT_ID")
        .or_else(|| non_empty_env(&env_get, "DBOX_AGENT_ID"))
        .or_else(|| {
            declared
                .and_then(|cfg| cfg.agent_id.as_deref())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            let trimmed = fallback_agent_id.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .ok_or_else(|| ConfigError::Contract {
            reason:
                "`[grimsel]` requires a non-empty `agent_id` (or `GRIMSEL_AGENT_ID` / `DBOX_AGENT_ID`)"
                    .to_string(),
        })?;

    let group_id = non_empty_env(&env_get, "GRIMSEL_GROUP_ID")
        .or_else(|| non_empty_env(&env_get, "DBOX_GROUP_ID"))
        .or_else(|| {
            declared
                .and_then(|cfg| cfg.group_id.as_deref())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| DEFAULT_GROUP_ID.to_string());

    let token_env_name = declared
        .and_then(|cfg| cfg.token_env.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_TOKEN_ENV);
    let auth_token = non_empty_env(&env_get, token_env_name)
        .or_else(|| non_empty_env(&env_get, DEFAULT_TOKEN_ENV))
        .or_else(|| non_empty_env(&env_get, "DBOX_SCOPED_TOKEN"))
        .or_else(|| non_empty_env(&env_get, "DBOX_TOKEN"));

    let delegation_env_name = declared
        .and_then(|cfg| cfg.delegation_env.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_DELEGATION_ENV);
    let delegation_token = non_empty_env(&env_get, delegation_env_name)
        .or_else(|| non_empty_env(&env_get, DEFAULT_DELEGATION_ENV))
        .or_else(|| non_empty_env(&env_get, "DBOX_DELEGATION_TOKEN"));

    let task_id_env_name = declared
        .and_then(|cfg| cfg.task_id_env.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_TASK_ID_ENV);
    let task_id = non_empty_env(&env_get, task_id_env_name)
        .or_else(|| non_empty_env(&env_get, DEFAULT_TASK_ID_ENV))
        .or_else(|| non_empty_env(&env_get, "DBOX_TASK_ID"));

    let conversation_env_name = declared
        .and_then(|cfg| cfg.conversation_id_env.as_deref())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_CONVERSATION_ID_ENV);
    let conversation_id = non_empty_env(&env_get, conversation_env_name)
        .or_else(|| non_empty_env(&env_get, "GRIMSEL_CONVERSATION_ID"))
        .or_else(|| non_empty_env(&env_get, DEFAULT_CONVERSATION_ID_ENV));

    let heartbeat_interval_secs = match non_empty_env(&env_get, "GRIMSEL_HEARTBEAT_INTERVAL_SECS") {
        Some(raw) => {
            let parsed = raw.parse::<u64>().map_err(|_| ConfigError::Contract {
                reason: format!(
                    "`GRIMSEL_HEARTBEAT_INTERVAL_SECS` must be a positive integer: {raw:?}"
                ),
            })?;
            if parsed == 0 {
                return Err(ConfigError::Contract {
                    reason: "`GRIMSEL_HEARTBEAT_INTERVAL_SECS` must be greater than 0".to_string(),
                });
            }
            parsed
        }
        None => {
            let secs = declared
                .and_then(|cfg| cfg.heartbeat_interval_secs)
                .unwrap_or(DEFAULT_HEARTBEAT_INTERVAL_SECS);
            if secs == 0 {
                return Err(ConfigError::Contract {
                    reason: "`[grimsel] heartbeat_interval_secs` must be greater than 0"
                        .to_string(),
                });
            }
            secs
        }
    };

    let timeout_secs = declared
        .and_then(|cfg| cfg.timeout_secs)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 {
        return Err(ConfigError::Contract {
            reason: "`[grimsel] timeout_secs` must be greater than 0".to_string(),
        });
    }

    let strict_record = declared.and_then(|cfg| cfg.strict_record).unwrap_or(false);

    let mut remote = policy::RemoteGrimselConfig::new(url, agent_id, group_id);
    remote.auth_token = auth_token;
    remote.delegation_token = delegation_token;
    remote.task_id = task_id;
    remote.conversation_id = conversation_id;
    remote.workload = workload;
    remote.heartbeat_interval = Duration::from_secs(heartbeat_interval_secs);
    remote.timeout = Duration::from_secs(timeout_secs);
    remote.strict_record = strict_record;

    Ok(Some(ResolvedGrimselConfig { remote }))
}

fn read_env(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

fn non_empty_env(env_get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    env_get(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn validate_grimsel_url(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| ConfigError::Contract {
        reason: format!("invalid `[grimsel] url` {trimmed:?}: {err}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ConfigError::Contract {
            reason: format!(
                "`[grimsel] url` must use http or https, got scheme {:?}",
                parsed.scheme()
            ),
        });
    }
    if parsed.host_str().is_none() {
        return Err(ConfigError::Contract {
            reason: format!("`[grimsel] url` must include a host: {trimmed:?}"),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::Contract {
            reason: "`[grimsel] url` must not contain a query string or fragment".to_string(),
        });
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn resolves_env_only_activation_without_toml_table() {
        let resolved = resolve_with(
            None,
            "my-box",
            Some("claude".to_string()),
            env_map(&[
                ("GRIMSEL_URL", "http://127.0.0.1:8080/"),
                ("GRIMSEL_AGENT_ID", "agent-01"),
                ("GRIMSEL_GROUP_ID", "team-alpha"),
                ("GRIMSEL_SCOPED_TOKEN", "tok-scoped"),
                ("GRIMSEL_DELEGATION_TOKEN", "tok-deleg"),
                ("GRIMSEL_TASK_ID", "task-7"),
                ("OPENHANDS_CONVERSATION_ID", "conv-123"),
                ("GRIMSEL_HEARTBEAT_INTERVAL_SECS", "10"),
            ]),
        )
        .expect("resolve")
        .expect("active");
        let cfg = resolved.as_remote_config();
        assert_eq!(cfg.url, "http://127.0.0.1:8080");
        assert_eq!(cfg.agent_id, "agent-01");
        assert_eq!(cfg.group_id, "team-alpha");
        assert_eq!(cfg.auth_token.as_deref(), Some("tok-scoped"));
        assert_eq!(cfg.delegation_token.as_deref(), Some("tok-deleg"));
        assert_eq!(cfg.task_id.as_deref(), Some("task-7"));
        assert_eq!(cfg.conversation_id.as_deref(), Some("conv-123"));
        assert_eq!(cfg.workload.as_deref(), Some("claude"));
        assert_eq!(cfg.heartbeat_interval, Duration::from_secs(10));
    }

    #[test]
    fn env_overrides_take_precedence_over_toml_and_custom_env_names_apply() {
        let toml_cfg = GrimselConfig {
            url: Some("http://toml.local:8080".to_string()),
            agent_id: Some("toml-agent".to_string()),
            group_id: Some("toml-group".to_string()),
            token_env: Some("CUSTOM_TOKEN_VAR".to_string()),
            delegation_env: Some("CUSTOM_DELEG_VAR".to_string()),
            task_id_env: None,
            conversation_id_env: Some("CUSTOM_CONV_VAR".to_string()),
            heartbeat_interval_secs: Some(20),
            timeout_secs: Some(9),
            strict_record: Some(true),
        };
        toml_cfg.validate().expect("valid toml");

        let resolved = resolve_with(
            Some(&toml_cfg),
            "fallback",
            None,
            env_map(&[
                ("DBOX_URL", "http://dbox.local:9090"),
                ("GRIMSEL_URL", "https://grimsel.example.com"),
                ("DBOX_AGENT_ID", "dbox-agent"),
                ("CUSTOM_TOKEN_VAR", "custom-tok"),
                ("GRIMSEL_SCOPED_TOKEN", "default-tok"),
                ("CUSTOM_DELEG_VAR", "custom-deleg"),
                ("CUSTOM_CONV_VAR", "custom-conv"),
                ("DBOX_TASK_ID", "dbox-task"),
            ]),
        )
        .expect("resolve")
        .expect("active");
        let cfg = resolved.as_remote_config();
        assert_eq!(cfg.url, "https://grimsel.example.com");
        assert_eq!(cfg.agent_id, "dbox-agent");
        assert_eq!(cfg.group_id, "toml-group");
        assert_eq!(cfg.auth_token.as_deref(), Some("custom-tok"));
        assert_eq!(cfg.delegation_token.as_deref(), Some("custom-deleg"));
        assert_eq!(cfg.task_id.as_deref(), Some("dbox-task"));
        assert_eq!(cfg.conversation_id.as_deref(), Some("custom-conv"));
        assert_eq!(cfg.heartbeat_interval, Duration::from_secs(20));
        assert_eq!(cfg.timeout, Duration::from_secs(9));
        assert!(cfg.strict_record);
    }

    #[test]
    fn box_dir_override_precedence_and_zero_heartbeat_refusal() {
        assert_eq!(
            resolve_box_dir_with(
                Path::new("/from/toml"),
                env_map(&[("GRIMSEL_BOX_DIR", "/from/grimsel")]),
            ),
            PathBuf::from("/from/grimsel")
        );
        assert_eq!(
            resolve_box_dir_with(Path::new("/from/toml"), env_map(&[])),
            PathBuf::from("/from/toml")
        );

        let bad_toml = GrimselConfig {
            url: Some("http://127.0.0.1:8080".to_string()),
            heartbeat_interval_secs: Some(0),
            ..Default::default()
        };
        assert!(bad_toml.validate().is_err());

        let bad_env = resolve_with(
            None,
            "box",
            None,
            env_map(&[
                ("GRIMSEL_URL", "http://127.0.0.1:8080"),
                ("GRIMSEL_HEARTBEAT_INTERVAL_SECS", "0"),
            ]),
        );
        assert!(bad_env.is_err());
    }

    #[test]
    fn local_mode_ignores_grimsel_box_dir_env_overrides() {
        let envs = env_map(&[("GRIMSEL_BOX_DIR", "/override/grimsel")]);
        assert_eq!(
            resolve_effective_box_dir_with(Path::new("/local/toml"), false, &envs),
            PathBuf::from("/local/toml"),
            "single-machine boxes without [grimsel] must not be redirected by grimsel env vars"
        );
        assert_eq!(
            resolve_effective_box_dir_with(Path::new("/local/toml"), true, &envs),
            PathBuf::from("/override/grimsel"),
            "remote grimsel mode must honor GRIMSEL_BOX_DIR"
        );
    }

    #[test]
    fn resolved_grimsel_config_debug_redacts_tokens() {
        const SYNTH_AUTH: &str = "SYNTH_BOX_AUTH_11223344";
        const SYNTH_DELEG: &str = "SYNTH_BOX_DELEG_55667788";

        let resolved = resolve_with(
            None,
            "agent-box",
            None,
            env_map(&[
                ("GRIMSEL_URL", "http://127.0.0.1:8080"),
                ("GRIMSEL_SCOPED_TOKEN", SYNTH_AUTH),
                ("GRIMSEL_DELEGATION_TOKEN", SYNTH_DELEG),
            ]),
        )
        .expect("resolve")
        .expect("active");

        let dbg = format!("{resolved:?}");
        assert!(!dbg.contains(SYNTH_AUTH), "Debug leaked auth token: {dbg}");
        assert!(
            !dbg.contains(SYNTH_DELEG),
            "Debug leaked delegation token: {dbg}"
        );
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn independent_role_processes_resolve_isolated_identities_and_envelopes() {
        let role_a_toml = GrimselConfig {
            url: Some("http://127.0.0.1:8080".to_string()),
            agent_id: Some("role-a".to_string()),
            group_id: Some("workspace-1".to_string()),
            task_id_env: Some("ROLE_A_TASK_ID".to_string()),
            ..Default::default()
        };
        role_a_toml.validate().expect("role a config valid");

        let role_b_toml = GrimselConfig {
            url: Some("http://127.0.0.1:8080".to_string()),
            agent_id: Some("role-b".to_string()),
            group_id: Some("workspace-1".to_string()),
            ..Default::default()
        };
        role_b_toml.validate().expect("role b config valid");

        let env_a = env_map(&[
            ("GRIMSEL_AGENT_ID", "agent-alpha"),
            ("GRIMSEL_SCOPED_TOKEN", "scoped-alpha"),
            ("GRIMSEL_DELEGATION_TOKEN", "deleg-alpha"),
            ("ROLE_A_TASK_ID", "task-alpha"),
            ("GRIMSEL_BOX_DIR", "/var/lib/box/alpha"),
        ]);
        let env_b = env_map(&[
            ("GRIMSEL_AGENT_ID", "agent-beta"),
            ("GRIMSEL_SCOPED_TOKEN", "scoped-beta"),
            ("GRIMSEL_DELEGATION_TOKEN", "deleg-beta"),
            ("GRIMSEL_TASK_ID", "task-beta"),
            ("GRIMSEL_BOX_DIR", "/var/lib/box/beta"),
        ]);

        let resolved_a = resolve_with(Some(&role_a_toml), "fallback-a", None, &env_a)
            .expect("resolve a")
            .expect("active a");
        let resolved_b = resolve_with(Some(&role_b_toml), "fallback-b", None, &env_b)
            .expect("resolve b")
            .expect("active b");

        let cfg_a = resolved_a.as_remote_config();
        let cfg_b = resolved_b.as_remote_config();
        assert_eq!(cfg_a.agent_id, "agent-alpha");
        assert_eq!(cfg_a.auth_token.as_deref(), Some("scoped-alpha"));
        assert_eq!(cfg_a.delegation_token.as_deref(), Some("deleg-alpha"));
        assert_eq!(cfg_a.task_id.as_deref(), Some("task-alpha"));

        assert_eq!(cfg_b.agent_id, "agent-beta");
        assert_eq!(cfg_b.auth_token.as_deref(), Some("scoped-beta"));
        assert_eq!(cfg_b.delegation_token.as_deref(), Some("deleg-beta"));
        assert_eq!(cfg_b.task_id.as_deref(), Some("task-beta"));

        assert_eq!(
            resolve_effective_box_dir_with(Path::new("/default/a"), true, &env_a),
            PathBuf::from("/var/lib/box/alpha")
        );
        assert_eq!(
            resolve_effective_box_dir_with(Path::new("/default/b"), true, &env_b),
            PathBuf::from("/var/lib/box/beta")
        );
    }
}
