//! The agent's configuration file (`/etc/familylinux/agent.toml`).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::paths;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentConfig {
    /// Old setting, kept so that existing files still load: the server now comes from `familylinux enroll`
    /// (`server.json` in the state directory). Only its host is still allowed by DNS whitelists.
    pub server_url: Option<String>,
    /// The policy file: written by `familylinux` commands when standalone, and with the policy from the server
    /// once enrolled (so it holds when the agent starts offline). Default `/etc/familylinux/policy.json`.
    pub policy_file: Option<PathBuf>,
    /// Where the agent keeps its database and credentials (root only).
    pub state_dir: PathBuf,
    /// The local socket used by the CLI and the PAM helper.
    pub socket: PathBuf,
    /// Log filter, e.g. `info` or `familylinux_agent=debug`. `RUST_LOG` overrides it.
    pub log_level: String,
    /// Development: log locks, logouts and kills instead of doing them (so that a developer who puts their
    /// own account into the policy is not logged out).
    pub dry_run: bool,
    /// Refuse to start programs a child may not use now (fanotify, root only). Off: they are closed right after
    /// they start instead.
    pub exec_guard: bool,
    /// Turn off the browsers' own secure DNS (Firefox and Chromium-based browsers, machine-wide) while the policy
    /// has a child, so that their lookups go through the child's filter. Root only.
    pub browser_policies: bool,
    /// With `browser_policies`: also force-install the FamilyLinux browser extension (rules for tabs that are already
    /// open, time per site) and turn off Chrome's incognito windows, where extensions do not run. Root only.
    pub browser_extension: bool,
    /// With `browser_extension`: keep the incognito windows of Chrome and the other Chromium-based browsers. The
    /// extension does not run there, so the rules do not reach their tabs. Default: turned off.
    pub chrome_incognito: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_url: None,
            policy_file: None,
            state_dir: PathBuf::from(paths::STATE_DIR),
            socket: PathBuf::from(paths::SOCKET),
            log_level: "info".into(),
            dry_run: false,
            exec_guard: true,
            browser_policies: true,
            browser_extension: true,
            chrome_incognito: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration in {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

impl AgentConfig {
    /// The policy file: the configured one, or the default.
    pub fn policy_path(&self) -> PathBuf {
        self.policy_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(paths::POLICY_FILE))
    }

    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Like [`load`](Self::load), but a missing file gives the defaults.
    /// The flag says whether the file existed.
    pub fn load_or_default(path: &Path) -> Result<(Self, bool), ConfigError> {
        match Self::load(path) {
            Ok(config) => Ok((config, true)),
            Err(ConfigError::Read { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                Ok((Self::default(), false))
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_gives_defaults() {
        let config = AgentConfig::parse("", Path::new("x")).expect("valid");
        assert_eq!(config, AgentConfig::default());
    }

    #[test]
    fn values_override_defaults() {
        let config = AgentConfig::parse(
            "server_url = \"https://familylinux.org\"\nsocket = \"/tmp/a.sock\"\n",
            Path::new("x"),
        )
        .expect("valid");
        assert_eq!(
            config.server_url.as_deref(),
            Some("https://familylinux.org")
        );
        assert_eq!(config.socket, PathBuf::from("/tmp/a.sock"));
        assert_eq!(config.state_dir, PathBuf::from(paths::STATE_DIR));
    }

    #[test]
    fn the_default_policy_file() {
        let mut config = AgentConfig::default();
        assert_eq!(config.policy_path(), PathBuf::from(paths::POLICY_FILE));
        config.server_url = Some("https://familylinux.org".into());
        assert_eq!(config.policy_path(), PathBuf::from(paths::POLICY_FILE));
        config.policy_file = Some("/tmp/p.json".into());
        assert_eq!(config.policy_path(), PathBuf::from("/tmp/p.json"));
    }

    #[test]
    fn unknown_key_is_an_error() {
        assert!(AgentConfig::parse("serverurl = \"x\"", Path::new("x")).is_err());
    }

    #[test]
    fn missing_file_gives_defaults() {
        let (config, existed) =
            AgentConfig::load_or_default(Path::new("/nonexistent/familylinux.toml")).expect("ok");
        assert!(!existed);
        assert_eq!(config, AgentConfig::default());
    }
}
