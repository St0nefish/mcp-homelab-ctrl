use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    /// Log panel grid rows (default: 2, min: 1)
    pub log_rows: usize,
    /// Log panel grid columns (default: 2, min: 1)
    pub log_cols: usize,
    /// Summary table height as percentage of terminal (default: 25, range: 10-80)
    pub summary_height_pct: u16,
    /// TUI refresh rate in milliseconds (default: 100, min: 16)
    pub tick_ms: u64,
    /// Directories to ignore during project discovery (in addition to hidden dirs)
    pub ignore_dirs: Vec<String>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            log_rows: 2,
            log_cols: 2,
            summary_height_pct: 25,
            tick_ms: 100,
            ignore_dirs: vec![".git".into(), "repositories".into(), "archive".into()],
        }
    }
}

impl UserConfig {
    /// Total number of log panels (and concurrent compose commands)
    pub fn panel_count(&self) -> usize {
        self.log_rows * self.log_cols
    }

    /// Load config from ~/.config/dcc/config.yaml, returning defaults if missing or unparseable.
    pub fn load() -> Self {
        let path = match Self::config_path() {
            Some(p) => p,
            None => return Self::default(),
        };

        if !path.exists() {
            // Auto-generate default config on first run
            let _ = Self::write_default(&path);
            return Self::default();
        }

        match std::fs::read_to_string(&path) {
            Ok(contents) => match serde_yaml::from_str::<UserConfig>(&contents) {
                Ok(config) => config.validated(),
                Err(_) => Self::default(),
            },
            Err(_) => Self::default(),
        }
    }

    /// Path to the config file: ~/.config/dcc/config.yaml
    fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("dcc").join("config.yaml"))
    }

    /// Write the default config file with comments.
    fn write_default(path: &PathBuf) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(
            path,
            "# dcc user configuration\n\
             \n\
             # Log panel grid dimensions (concurrency = rows * cols)\n\
             log_rows: 2\n\
             log_cols: 2\n\
             \n\
             # Summary table height as percentage of terminal (default: 25)\n\
             summary_height_pct: 25\n\
             \n\
             # TUI refresh rate in milliseconds (default: 100)\n\
             tick_ms: 100\n\
             \n\
             # Directories to ignore during project discovery (in addition to hidden dirs)\n\
             ignore_dirs:\n\
             \x20 - .git\n\
             \x20 - repositories\n\
             \x20 - archive\n",
        )
    }

    /// Clamp all fields to valid ranges.
    fn validated(mut self) -> Self {
        self.log_rows = self.log_rows.max(1);
        self.log_cols = self.log_cols.max(1);
        self.summary_height_pct = self.summary_height_pct.clamp(10, 80);
        self.tick_ms = self.tick_ms.max(16);
        // Ensure .git is always ignored
        if !self.ignore_dirs.iter().any(|d| d == ".git") {
            self.ignore_dirs.push(".git".into());
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_values() {
        let config = UserConfig::default();
        assert_eq!(config.log_rows, 2);
        assert_eq!(config.log_cols, 2);
        assert_eq!(config.panel_count(), 4);
        assert_eq!(config.summary_height_pct, 25);
        assert_eq!(config.tick_ms, 100);
        assert_eq!(config.ignore_dirs.len(), 3);
    }

    #[test]
    fn test_panel_count() {
        let mut config = UserConfig::default();
        config.log_rows = 3;
        config.log_cols = 2;
        assert_eq!(config.panel_count(), 6);
    }

    #[test]
    fn test_validation_clamps() {
        let config = UserConfig {
            log_rows: 0,
            log_cols: 0,
            summary_height_pct: 5,
            tick_ms: 1,
            ignore_dirs: vec![],
        }
        .validated();

        assert_eq!(config.log_rows, 1);
        assert_eq!(config.log_cols, 1);
        assert_eq!(config.summary_height_pct, 10);
        assert_eq!(config.tick_ms, 16);
        assert!(config.ignore_dirs.contains(&".git".to_string()));
    }

    #[test]
    fn test_validation_upper_clamp() {
        let config = UserConfig {
            summary_height_pct: 95,
            ..Default::default()
        }
        .validated();

        assert_eq!(config.summary_height_pct, 80);
    }

    #[test]
    fn test_deserialize_partial_yaml() {
        let yaml = "log_rows: 3\n";
        let config: UserConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.log_rows, 3);
        assert_eq!(config.log_cols, 2); // default
        assert_eq!(config.tick_ms, 100); // default
    }

    #[test]
    fn test_git_always_in_ignore() {
        let config = UserConfig {
            ignore_dirs: vec!["repositories".into()],
            ..Default::default()
        }
        .validated();

        assert!(config.ignore_dirs.contains(&".git".to_string()));
    }
}
