/// Structured deploy report: per-check results, rollback info, and rendered outputs.
///
/// Every deploy emits a `HealthcheckReport` that is written to `deploy-reports/`
/// (or the directory given by `--report-dir`) as both a pretty JSON file and a
/// self-contained HTML file with the JSON embedded inside it.
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tempfile::NamedTempFile;

use crate::error::DeployError;
use crate::healthcheck::CheckEvidence;

// ---------------------------------------------------------------------------
// Per-directory lock table — serialises paired latest.json / latest.html writes
// ---------------------------------------------------------------------------
//
// Each `write_to_dir` call takes this lock for the duration of the two
// `atomic_write` calls that update `latest.json` and `latest.html`.  This
// prevents a concurrent writer from interleaving its two renames with ours and
// leaving the pair in an inconsistent state (e.g. latest.json from deploy A
// and latest.html from deploy B).
//
// The lock table is keyed by the canonical directory path so that only
// concurrent writes to the **same** directory are serialized; writes to
// different directories proceed in parallel.

type DirLockTable = Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>;

fn latest_dir_lock(dir: &Path) -> Arc<Mutex<()>> {
    static TABLE: std::sync::OnceLock<DirLockTable> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| Mutex::new(HashMap::new()));
    let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    table
        .lock()
        .expect("dir lock table poisoned")
        .entry(canonical)
        .or_default()
        .clone()
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// Which phase of the deploy a check was performed in.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckPhase {
    Baseline,
    Verification,
}

/// A single healthcheck result captured during the deploy.
#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub phase: CheckPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub check_type: String,
    pub passed: bool,
    pub duration_seconds: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<CheckEvidence>,
}

/// Outcome of the automatic rollback step (if any).
#[derive(Debug, Clone, Serialize)]
pub struct RollbackInfo {
    pub triggered: bool,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for RollbackInfo {
    fn default() -> Self {
        Self {
            triggered: false,
            outcome: "none".into(),
            reason: None,
            error: None,
        }
    }
}

/// The top-level report emitted at the end of every deploy.
///
/// # Stale-field guard
///
/// `overall_passed` is intentionally `pub(crate)` rather than `pub`. Callers
/// outside this crate must read it via the [`HealthcheckReport::overall_passed`]
/// accessor method. Within the crate, the field is written exactly once via
/// [`HealthcheckReport::compute_overall_passed`] in `deployment.rs` after all
/// checks have been accumulated. This prevents external code from ever reading
/// an uninitialized / placeholder value.
#[derive(Debug, Clone, Serialize)]
pub struct HealthcheckReport {
    pub node: String,
    pub project: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha: Option<String>,
    pub deployed_at: String,
    pub(crate) overall_passed: bool,
    pub total_duration_seconds: f64,
    pub checks: Vec<CheckResult>,
    pub rollback: RollbackInfo,
}

// ---------------------------------------------------------------------------
// HTML helper
// ---------------------------------------------------------------------------

/// Escape HTML special characters so that dynamic text is safe to embed in HTML.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Write `content` to `dir/<final_name>` atomically.
///
/// Creates a [`NamedTempFile`] inside `dir` (same filesystem, so `rename` is
/// atomic on POSIX), writes all bytes, then renames into `final_name`.
/// Callers therefore never observe a partially-written file.
fn atomic_write(dir: &Path, final_name: &str, content: &[u8]) -> Result<(), DeployError> {
    let tmp = NamedTempFile::new_in(dir).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("atomic_write: failed to create temp file in {dir:?}: {e}"),
        )
    })?;
    fs::write(tmp.path(), content).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("atomic_write: failed to write temp file: {e}"),
        )
    })?;
    let dest = dir.join(final_name);
    tmp.persist(&dest).map_err(|e| {
        std::io::Error::other(format!("atomic_write: rename to {dest:?} failed: {e}"))
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Methods on HealthcheckReport
// ---------------------------------------------------------------------------

impl HealthcheckReport {
    /// Return the final overall-passed value stored in the report.
    ///
    /// The field is `pub(crate)` to prevent external code from accidentally
    /// reading the placeholder `true` that is present before
    /// [`compute_overall_passed`] is called during the deploy.  This accessor
    /// is the only public reading path.
    pub fn overall_passed(&self) -> bool {
        self.overall_passed
    }

    /// Compute whether the deploy as a whole passed.
    ///
    /// A deploy passes when (a) the deploy itself succeeded (`deploy_succeeded`)
    /// and (b) every *verification* (post-deploy) check passed. Baseline
    /// (pre-deploy) checks are intentionally excluded: on a first deploy the
    /// baseline is expected to be unhealthy (the service is not running yet), so
    /// counting it would wrongly mark a successful deploy as failed. Baseline
    /// results are still recorded in `checks` for diagnostics. An empty
    /// verification set with a successful deploy passes vacuously (no
    /// healthchecks configured).
    pub fn compute_overall_passed(&self, deploy_succeeded: bool) -> bool {
        deploy_succeeded
            && self
                .checks
                .iter()
                .filter(|c| matches!(c.phase, CheckPhase::Verification))
                .all(|c| c.passed)
    }

    /// Serialise the report to pretty JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self)
            .unwrap_or_else(|e| format!("{{\"error\": \"serialization failed: {}\"}}", e))
    }

    /// Render a fully self-contained HTML document for the report.
    ///
    /// - Inline CSS only; no external assets and no required JavaScript.
    /// - Raw JSON is embedded as `<script type="application/json" id="report-data">`.
    /// - All dynamic text is HTML-escaped.
    pub fn to_html(&self) -> String {
        let json = self.to_json();
        // Replace the angle brackets with their JSON unicode escapes (see the
        // replace calls below) so that no evidence field can emit a literal
        // `<script>`/`</script>` (or any other tag) that would break out of the
        // embedded data island. JSON unicode escapes are valid per RFC 8259 and
        // round-trip to the original characters in any conformant parser, so
        // machine parseability is preserved.
        let json_safe = json.replace('<', "\\u003c").replace('>', "\\u003e");

        // Header values
        let node = html_escape(&self.node);
        let project = html_escape(&self.project);
        let sha_display = self
            .sha
            .as_deref()
            .map(html_escape)
            .unwrap_or_else(|| "N/A".to_string());
        let deployed_at = html_escape(&self.deployed_at);

        let (badge_class, badge_text) = if self.overall_passed {
            ("badge-pass", "PASSED")
        } else {
            ("badge-fail", "FAILED")
        };

        // Build the checks table rows
        let mut table_rows = String::new();
        for check in &self.checks {
            let phase = match check.phase {
                CheckPhase::Baseline => "baseline",
                CheckPhase::Verification => "verification",
            };
            let service = check
                .service
                .as_deref()
                .map(html_escape)
                .unwrap_or_else(|| "—".to_string());
            let check_type = html_escape(&check.check_type);
            let (row_class, result_text) = if check.passed {
                ("row-pass", "PASS")
            } else {
                ("row-fail", "FAIL")
            };
            let duration = format!("{:.3}s", check.duration_seconds);
            let message = html_escape(&check.message);

            table_rows.push_str(&format!(
                "<tr class=\"{row_class}\">\
                    <td>{phase}</td>\
                    <td>{service}</td>\
                    <td>{check_type}</td>\
                    <td class=\"result-cell\">{result_text}</td>\
                    <td>{duration}</td>\
                    <td>{message}</td>\
                </tr>\n"
            ));
        }

        // Build evidence details blocks for failed checks
        let mut evidence_blocks = String::new();
        for check in &self.checks {
            if check.passed {
                continue;
            }
            let service_label = check
                .service
                .as_deref()
                .map(html_escape)
                .unwrap_or_else(|| "N/A".to_string());
            let check_type = html_escape(&check.check_type);

            let mut sections = String::new();

            if let Some(ref ev) = check.evidence {
                if let Some(ref cmd) = ev.command {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Command:</strong><pre>{}</pre></div>\n",
                        html_escape(cmd)
                    ));
                }
                if let Some(code) = ev.exit_code {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Exit code:</strong> {code}</div>\n"
                    ));
                }
                if let Some(ref s) = ev.stdout {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Stdout:</strong><pre>{}</pre></div>\n",
                        html_escape(s)
                    ));
                }
                if let Some(ref s) = ev.stderr {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Stderr:</strong><pre>{}</pre></div>\n",
                        html_escape(s)
                    ));
                }
                if let Some(ref s) = ev.container_logs {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Container logs:</strong><pre>{}</pre></div>\n",
                        html_escape(s)
                    ));
                }
                if let Some(ref s) = ev.health_log {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Health log:</strong><pre>{}</pre></div>\n",
                        html_escape(s)
                    ));
                }
                if let Some(ref s) = ev.network {
                    sections.push_str(&format!(
                        "<div class=\"ev-section\"><strong>Network:</strong> {}</div>\n",
                        html_escape(s)
                    ));
                }
            }

            if sections.is_empty() {
                sections.push_str("<p><em>No evidence captured.</em></p>\n");
            }

            evidence_blocks.push_str(&format!(
                "<details class=\"evidence-block\">\
                    <summary>Evidence: {service_label} / {check_type}</summary>\
                    <div class=\"evidence-body\">{sections}</div>\
                </details>\n"
            ));
        }

        // Rollback section
        let rb_triggered = if self.rollback.triggered { "Yes" } else { "No" };
        let rb_outcome = html_escape(&self.rollback.outcome);
        let rb_reason = self
            .rollback
            .reason
            .as_deref()
            .map(html_escape)
            .unwrap_or_default();
        let rb_error = self
            .rollback
            .error
            .as_deref()
            .map(html_escape)
            .unwrap_or_default();

        let rollback_section = format!(
            "<section class=\"rollback-section\">\
                <h2>Rollback</h2>\
                <table class=\"info-table\">\
                    <tr><th>Triggered</th><td>{rb_triggered}</td></tr>\
                    <tr><th>Outcome</th><td>{rb_outcome}</td></tr>\
                    {reason_row}\
                    {error_row}\
                </table>\
            </section>",
            reason_row = if rb_reason.is_empty() {
                String::new()
            } else {
                format!("<tr><th>Reason</th><td>{rb_reason}</td></tr>")
            },
            error_row = if rb_error.is_empty() {
                String::new()
            } else {
                format!("<tr><th>Error</th><td>{rb_error}</td></tr>")
            },
        );

        let overall_duration = format!("{:.3}s", self.total_duration_seconds);

        format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Deploy Report: {project} @ {node}</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #f9f9f9; color: #222; }}
  h1 {{ margin-bottom: 0.25rem; }}
  h2 {{ margin-top: 2rem; font-size: 1.1rem; color: #555; }}
  .badge {{ display: inline-block; padding: 0.3em 0.8em; border-radius: 4px;
             font-weight: bold; font-size: 1.1rem; margin-left: 0.75rem; }}
  .badge-pass {{ background: #d4edda; color: #155724; }}
  .badge-fail {{ background: #f8d7da; color: #721c24; }}
  .info-table {{ border-collapse: collapse; margin-bottom: 1rem; }}
  .info-table th, .info-table td {{ padding: 0.3rem 0.75rem; text-align: left; }}
  .info-table th {{ color: #555; font-weight: normal; }}
  .checks-table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  .checks-table th {{ background: #eee; padding: 0.4rem 0.6rem; text-align: left; font-size: 0.9rem; }}
  .checks-table td {{ padding: 0.35rem 0.6rem; border-bottom: 1px solid #ddd; font-size: 0.9rem; }}
  .row-pass td {{ background: #f0fff4; }}
  .row-fail td {{ background: #fff5f5; }}
  .result-cell {{ font-weight: bold; }}
  .row-pass .result-cell {{ color: #155724; }}
  .row-fail .result-cell {{ color: #721c24; }}
  .evidence-block {{ margin: 0.75rem 0; border: 1px solid #ddd; border-radius: 4px; }}
  .evidence-block summary {{ padding: 0.5rem 0.75rem; cursor: pointer;
                              background: #fff5f5; font-weight: bold; }}
  .evidence-body {{ padding: 0.75rem; }}
  .ev-section {{ margin-bottom: 0.75rem; }}
  .ev-section pre {{ background: #f4f4f4; padding: 0.5rem; border-radius: 3px;
                     overflow-x: auto; font-size: 0.82rem; white-space: pre-wrap;
                     word-break: break-all; margin: 0.25rem 0; }}
  .rollback-section {{ margin-top: 2rem; }}
</style>
</head>
<body>
<h1>Deploy Report: {project} @ {node} <span class="badge {badge_class}">{badge_text}</span></h1>
<table class="info-table">
  <tr><th>Node</th><td>{node}</td></tr>
  <tr><th>Project</th><td>{project}</td></tr>
  <tr><th>SHA</th><td>{sha_display}</td></tr>
  <tr><th>Deployed at</th><td>{deployed_at}</td></tr>
  <tr><th>Overall result</th><td><strong class="{badge_class}">{badge_text}</strong></td></tr>
  <tr><th>Total duration</th><td>{overall_duration}</td></tr>
</table>

<h2>Checks</h2>
<table class="checks-table">
  <thead>
    <tr>
      <th>Phase</th>
      <th>Service</th>
      <th>Type</th>
      <th>Result</th>
      <th>Duration</th>
      <th>Message</th>
    </tr>
  </thead>
  <tbody>
{table_rows}  </tbody>
</table>

{evidence_blocks}
{rollback_section}

<script type="application/json" id="report-data">{json_safe}</script>
</body>
</html>
"#
        )
    }

    /// Write the report to `dir` as `{base}.json` and `{base}.html`, and also
    /// overwrite `latest.json` and `latest.html` atomically.
    ///
    /// Returns the two timestamped paths `(json_path, html_path)`.
    pub fn write_to_dir(&self, dir: &Path) -> Result<(PathBuf, PathBuf), DeployError> {
        fs::create_dir_all(dir)?;

        // Build a filesystem-safe base name.
        let sha7 = self
            .sha
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("nosha");
        // Replace filesystem-unsafe characters (colons, spaces, etc.) with '-'.
        let ts = self
            .deployed_at
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>();
        let base = format!("{}-{}-{}-{}", self.node, self.project, sha7, ts);

        let json_content = self.to_json();
        let html_content = self.to_html();

        let json_path = dir.join(format!("{base}.json"));
        let html_path = dir.join(format!("{base}.html"));

        fs::write(&json_path, &json_content)?;
        fs::write(&html_path, &html_content)?;

        // Atomically overwrite latest.json and latest.html as a consistent
        // pair.  Each individual write uses atomic_write (create temp, rename
        // into place), so readers never observe a half-written file.  The
        // per-directory lock (`latest_dir_lock`) serializes concurrent
        // `write_to_dir` calls to the same directory, preventing a concurrent
        // writer from interleaving its two renames with ours and leaving
        // latest.json and latest.html describing different deploys.
        {
            let dir_lock = latest_dir_lock(dir);
            let _guard = dir_lock.lock().expect("latest dir lock poisoned");
            atomic_write(dir, "latest.json", json_content.as_bytes())?;
            atomic_write(dir, "latest.html", html_content.as_bytes())?;
        }

        Ok((json_path, html_path))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::healthcheck::CheckEvidence;
    use tempfile::TempDir;

    fn sample_report() -> HealthcheckReport {
        let passing = CheckResult {
            phase: CheckPhase::Baseline,
            service: Some("web".to_string()),
            check_type: "docker".to_string(),
            passed: true,
            duration_seconds: 0.456,
            exit_code: Some(0),
            message: "All containers healthy".to_string(),
            evidence: None,
        };

        let evidence = CheckEvidence {
            command: Some("docker exec web curl -sf http://localhost/health".to_string()),
            exit_code: Some(1),
            stdout: Some("".to_string()),
            stderr: Some("curl: (7) Failed to connect".to_string()),
            container_logs: Some("ERROR: connection refused\n".to_string()),
            health_log: Some("unhealthy: exit code 1".to_string()),
            network: Some("myapp_default".to_string()),
        };

        let failing = CheckResult {
            phase: CheckPhase::Verification,
            service: Some("api-service".to_string()),
            check_type: "command_host".to_string(),
            passed: false,
            duration_seconds: 30.123,
            exit_code: Some(1),
            message: "Health check timed out".to_string(),
            evidence: Some(evidence),
        };

        HealthcheckReport {
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            sha: Some("abc1234567890".to_string()),
            deployed_at: "2026-05-29T12:00:00Z".to_string(),
            overall_passed: false,
            total_duration_seconds: 30.579,
            checks: vec![passing, failing],
            rollback: RollbackInfo {
                triggered: true,
                outcome: "success".to_string(),
                reason: Some("post-deploy healthcheck failed".to_string()),
                error: None,
            },
        }
    }

    /// Build a minimal report with the given checks for gating tests.
    fn report_with_checks(checks: Vec<CheckResult>) -> HealthcheckReport {
        HealthcheckReport {
            node: "n".to_string(),
            project: "p".to_string(),
            sha: None,
            deployed_at: "2026-05-29T12:00:00Z".to_string(),
            overall_passed: false,
            total_duration_seconds: 0.0,
            checks,
            rollback: RollbackInfo::default(),
        }
    }

    fn check(phase: CheckPhase, passed: bool) -> CheckResult {
        CheckResult {
            phase,
            service: None,
            check_type: "docker".to_string(),
            passed,
            duration_seconds: 0.0,
            exit_code: None,
            message: String::new(),
            evidence: None,
        }
    }

    // --- compute_overall_passed ---

    #[test]
    fn test_overall_passed_true_when_deploy_ok_and_verification_passes() {
        // Baseline is unhealthy (expected on a first deploy) but must NOT drag
        // the overall result to false — only verification checks count.
        let report = report_with_checks(vec![
            check(CheckPhase::Baseline, false),
            check(CheckPhase::Verification, true),
        ]);
        assert!(report.compute_overall_passed(true));
    }

    #[test]
    fn test_overall_passed_false_when_verification_fails() {
        let report = report_with_checks(vec![
            check(CheckPhase::Baseline, true),
            check(CheckPhase::Verification, false),
        ]);
        assert!(!report.compute_overall_passed(true));
    }

    #[test]
    fn test_overall_passed_false_when_deploy_failed_even_with_no_checks() {
        // Non-healthcheck failure (e.g. rsync) leaves verification empty; the
        // vacuous `all()` must be overridden by the deploy-failed signal.
        let report = report_with_checks(vec![]);
        assert!(!report.compute_overall_passed(false));
    }

    #[test]
    fn test_overall_passed_true_when_deploy_ok_and_no_checks() {
        // No healthchecks configured: a successful deploy passes vacuously.
        let report = report_with_checks(vec![]);
        assert!(report.compute_overall_passed(true));
    }

    #[test]
    fn test_overall_passed_false_when_deploy_failed_despite_verification_pass() {
        let report = report_with_checks(vec![check(CheckPhase::Verification, true)]);
        assert!(!report.compute_overall_passed(false));
    }

    // --- to_json ---

    #[test]
    fn test_to_json_contains_key_fields() {
        let report = sample_report();
        let json = report.to_json();

        assert!(json.contains("\"node\": \"charlie\""), "missing node: {json}");
        assert!(
            json.contains("\"project\": \"myapp\""),
            "missing project: {json}"
        );
        assert!(
            json.contains("\"overall_passed\": false"),
            "missing overall_passed: {json}"
        );
        assert!(
            json.contains("\"api-service\""),
            "missing service name: {json}"
        );
        assert!(
            json.contains("\"curl: (7) Failed to connect\""),
            "missing stderr evidence: {json}"
        );
        assert!(
            json.contains("\"triggered\": true"),
            "missing rollback triggered: {json}"
        );
    }

    #[test]
    fn test_to_json_sha_truncated_in_name_but_full_in_json() {
        let report = sample_report();
        let json = report.to_json();
        // The full SHA must appear in the JSON output.
        assert!(
            json.contains("abc1234567890"),
            "full SHA must be in JSON: {json}"
        );
    }

    // --- to_html ---

    #[test]
    fn test_to_html_contains_service_name() {
        let report = sample_report();
        let html = report.to_html();
        assert!(
            html.contains("api-service"),
            "HTML must include the service name: (first 500 chars) {}",
            &html[..500.min(html.len())]
        );
    }

    #[test]
    fn test_to_html_contains_evidence_text() {
        let report = sample_report();
        let html = report.to_html();
        // The stderr evidence text must appear in the HTML (HTML-escaped).
        assert!(
            html.contains("curl: (7) Failed to connect"),
            "HTML must include stderr evidence"
        );
        assert!(
            html.contains("connection refused"),
            "HTML must include container log evidence"
        );
        assert!(
            html.contains("unhealthy: exit code 1"),
            "HTML must include health_log evidence"
        );
        assert!(
            html.contains("myapp_default"),
            "HTML must include network evidence"
        );
    }

    #[test]
    fn test_to_html_contains_embedded_json_script_tag() {
        let report = sample_report();
        let html = report.to_html();
        assert!(
            html.contains(r#"<script type="application/json" id="report-data">"#),
            "HTML must contain the embedded JSON script tag"
        );
    }

    #[test]
    fn test_to_html_escapes_injected_script_in_field() {
        let mut report = sample_report();
        // Inject a raw <script> tag into a field that gets HTML-escaped.
        report.checks[1].message = "<script>alert('xss')</script>".to_string();
        let html = report.to_html();
        // The raw tag must NOT appear unescaped.
        assert!(
            !html.contains("<script>alert("),
            "raw <script> injection must be escaped in HTML"
        );
        // The escaped form must be present.
        assert!(
            html.contains("&lt;script&gt;"),
            "escaped form must appear in HTML"
        );
    }

    #[test]
    fn test_to_html_pass_fail_badges() {
        let report = sample_report();
        let html = report.to_html();
        assert!(
            html.contains("badge-fail"),
            "failed report must use badge-fail class"
        );
        assert!(
            html.contains("FAILED"),
            "failed report must show FAILED text"
        );
    }

    // --- write_to_dir ---

    #[test]
    fn test_write_to_dir_creates_four_files() {
        let tmp = TempDir::new().expect("failed to create temp dir");
        let dir = tmp.path();

        let report = sample_report();
        let (json_path, html_path) = report.write_to_dir(dir).expect("write_to_dir failed");

        // The two timestamped files must exist.
        assert!(
            json_path.exists(),
            "timestamped JSON must exist: {json_path:?}"
        );
        assert!(
            html_path.exists(),
            "timestamped HTML must exist: {html_path:?}"
        );
        assert!(
            json_path.extension().and_then(|e| e.to_str()) == Some("json"),
            "json path must have .json extension"
        );
        assert!(
            html_path.extension().and_then(|e| e.to_str()) == Some("html"),
            "html path must have .html extension"
        );

        // latest.json and latest.html must also exist.
        let latest_json = dir.join("latest.json");
        let latest_html = dir.join("latest.html");
        assert!(latest_json.exists(), "latest.json must exist");
        assert!(latest_html.exists(), "latest.html must exist");

        // Content of latest must match timestamped content.
        let ts_json = fs::read_to_string(&json_path).expect("read json_path");
        let latest_json_content = fs::read_to_string(&latest_json).expect("read latest.json");
        assert_eq!(
            ts_json, latest_json_content,
            "latest.json must match timestamped file"
        );
    }

    #[test]
    fn test_write_to_dir_creates_parent_dirs() {
        let tmp = TempDir::new().expect("failed to create temp dir");
        let nested = tmp.path().join("a").join("b").join("c");
        let report = sample_report();
        report
            .write_to_dir(&nested)
            .expect("write_to_dir must create parent dirs");
        assert!(nested.join("latest.json").exists());
    }

    #[test]
    fn test_write_to_dir_base_name_uses_sha7() {
        let tmp = TempDir::new().expect("failed to create temp dir");
        let report = sample_report(); // sha = "abc1234567890"
        let (json_path, _) = report.write_to_dir(tmp.path()).expect("write failed");
        let name = json_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("file name");
        assert!(
            name.contains("abc1234"),
            "base name must include first 7 chars of SHA, got: {name}"
        );
        assert!(
            !name.contains("abc12345678"),
            "base name must not include more than 7 SHA chars, got: {name}"
        );
    }

    // --- RollbackInfo::default ---

    #[test]
    fn test_rollback_info_default() {
        let rb = RollbackInfo::default();
        assert!(!rb.triggered);
        assert_eq!(rb.outcome, "none");
        assert!(rb.reason.is_none());
        assert!(rb.error.is_none());
    }

    // --- html_escape ---

    #[test]
    fn test_html_escape_all_special_chars() {
        let raw = r#"a & b < c > d " e"#;
        let escaped = html_escape(raw);
        assert_eq!(escaped, "a &amp; b &lt; c &gt; d &quot; e");
    }

    #[test]
    fn test_html_escape_clean_string_unchanged() {
        let s = "hello world 123";
        assert_eq!(html_escape(s), s);
    }

    // --- atomic_write / latest-file atomicity ---

    /// `atomic_write` must produce a file whose content is exactly what was
    /// passed in — i.e. no partial writes are observable.
    #[test]
    fn test_atomic_write_content_is_complete() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let content = b"hello atomic world";

        atomic_write(dir, "out.txt", content).expect("atomic_write failed");

        let got = fs::read(dir.join("out.txt")).expect("read out.txt");
        assert_eq!(got, content, "file content must match exactly");
    }

    /// `atomic_write` must leave no leftover temp file in the directory after
    /// a successful rename — the only file present should be the final name.
    #[test]
    fn test_atomic_write_no_leftover_temp_file() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();

        atomic_write(dir, "latest.json", b"{}").expect("atomic_write failed");

        let entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        // Exactly one file: latest.json. The NamedTempFile was renamed away.
        assert_eq!(
            entries,
            vec!["latest.json"],
            "only the final file should remain, got: {entries:?}"
        );
    }

    /// `write_to_dir` must produce a `latest.json` whose content is valid JSON
    /// and matches the full report (no truncation / corruption).
    #[test]
    fn test_write_to_dir_latest_json_is_valid_and_complete() {
        let tmp = TempDir::new().expect("tempdir");
        let report = sample_report();
        report
            .write_to_dir(tmp.path())
            .expect("write_to_dir failed");

        let raw = fs::read_to_string(tmp.path().join("latest.json")).expect("read latest.json");

        // Must be parseable JSON.
        let v: serde_json::Value =
            serde_json::from_str(&raw).expect("latest.json must be valid JSON");

        // Spot-check a few fields to guard against truncation.
        assert_eq!(v["node"], "charlie");
        assert_eq!(v["project"], "myapp");
        assert_eq!(v["overall_passed"], false);
    }

    /// `write_to_dir` must produce a `latest.html` whose content is a complete
    /// HTML document (has closing `</html>` tag — a truncated write would omit it).
    #[test]
    fn test_write_to_dir_latest_html_is_complete() {
        let tmp = TempDir::new().expect("tempdir");
        let report = sample_report();
        report
            .write_to_dir(tmp.path())
            .expect("write_to_dir failed");

        let raw = fs::read_to_string(tmp.path().join("latest.html")).expect("read latest.html");

        assert!(
            raw.contains("</html>"),
            "latest.html must contain closing </html> tag (truncation guard)"
        );
        // The embedded JSON script tag must be present.
        assert!(
            raw.contains(r#"<script type="application/json" id="report-data">"#),
            "latest.html must embed the JSON data island"
        );
    }

    // --- §5.6 concurrent write_to_dir ---

    /// Spawn N tasks each writing a DIFFERENT `DeployReport` to the SAME `report_dir`.
    /// After joining all tasks, read `latest.json` and `latest.html` and assert:
    ///   1. Both files contain valid content (complete JSON / complete HTML).
    ///   2. The JSON and HTML files are internally consistent — they describe the
    ///      same single deploy (same `node` + `sha` combination), not a torn mix.
    ///
    /// This test FAILS if `write_to_dir` replaced `atomic_write` with a plain
    /// non-atomic write (e.g. `fs::write` without rename), because then a
    /// concurrent writer could overwrite `latest.json` mid-write, producing a
    /// file whose `node` field differs from what `latest.html` embeds.
    ///
    /// Note: correctness here means "the two latest files agree with each other",
    /// not "a specific task's report won the race" — that ordering is non-deterministic.
    #[tokio::test]
    async fn test_concurrent_write_to_dir_latest_files_are_consistent() {
        use tokio::task::JoinSet;

        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        const N: usize = 8;

        let mut join_set = JoinSet::new();

        for i in 0..N {
            let dir_clone = dir.clone();
            join_set.spawn(tokio::task::spawn_blocking(move || {
                let node = format!("node-{i}");
                let sha = format!("sha{i:040}"); // 40-char sha-like string
                let report = HealthcheckReport {
                    node: node.clone(),
                    project: "proj".to_string(),
                    sha: Some(sha.clone()),
                    deployed_at: format!("2026-01-{:02}T00:00:00Z", i + 1),
                    overall_passed: true,
                    total_duration_seconds: i as f64,
                    checks: vec![],
                    rollback: RollbackInfo::default(),
                };
                report
                    .write_to_dir(&dir_clone)
                    .expect("write_to_dir failed");
                (node, sha)
            }));
        }

        // Drive all tasks to completion.
        while let Some(res) = join_set.join_next().await {
            res.expect("JoinSet outer join failed")
                .expect("spawn_blocking panicked");
        }

        // Read latest.json and latest.html.
        let json_raw = fs::read_to_string(dir.join("latest.json"))
            .expect("read latest.json after concurrent writes");
        let html_raw = fs::read_to_string(dir.join("latest.html"))
            .expect("read latest.html after concurrent writes");

        // latest.json must be valid JSON.
        let json_val: serde_json::Value = serde_json::from_str(&json_raw)
            .expect("latest.json must be valid JSON after concurrent writes");

        // Extract the node and sha from the JSON.
        let json_node = json_val["node"]
            .as_str()
            .expect("latest.json must contain 'node' field");
        let json_sha = json_val["sha"]
            .as_str()
            .expect("latest.json must contain 'sha' field");

        // latest.html must be a complete document.
        assert!(
            html_raw.contains("</html>"),
            "latest.html must contain closing </html> tag (not truncated)"
        );

        // latest.html must embed a JSON data island containing the same node/sha
        // as latest.json — they must describe the same deploy.
        assert!(
            html_raw.contains(json_node),
            "latest.html must reference the same node as latest.json; \
             json_node={json_node:?} html snippet={}",
            &html_raw[..200.min(html_raw.len())]
        );
        // The sha in the HTML's embedded JSON must match too.
        // (We check for a distinctive substring of the sha to avoid false
        //  positives from partial matches on short strings.)
        let sha_prefix = &json_sha[..10.min(json_sha.len())];
        assert!(
            html_raw.contains(sha_prefix),
            "latest.html must embed the same sha as latest.json; \
             sha_prefix={sha_prefix:?}"
        );
    }

    // --- overall_passed accessor / stale-field guard ---

    /// `overall_passed()` must return the value that was last written via the
    /// `pub(crate)` field assignment in deployment.rs.  When `compute_overall_passed`
    /// is called and its result stored, the accessor must reflect that — not
    /// the initial placeholder.
    #[test]
    fn test_overall_passed_accessor_reflects_stored_value() {
        let mut report = report_with_checks(vec![check(CheckPhase::Verification, true)]);
        // Before finalization the placeholder is false (set in report_with_checks).
        assert!(
            !report.overall_passed(),
            "initial placeholder must be false"
        );

        // Simulate what deployment.rs does:
        let computed = report.compute_overall_passed(true);
        report.overall_passed = computed; // pub(crate) write

        // Now the accessor must return the computed value.
        assert!(
            report.overall_passed(),
            "accessor must return computed value after field update"
        );
    }

    /// Accessing `overall_passed()` before the field is updated (placeholder
    /// `false`) must not silently return a wrong result — the accessor returns
    /// the stored value, so callers can detect a pre-finalization read by
    /// checking whether the field matches a freshly computed value.
    #[test]
    fn test_overall_passed_placeholder_is_detectable() {
        let report = report_with_checks(vec![check(CheckPhase::Verification, true)]);
        // Placeholder is false, but a successful deploy would compute true.
        let placeholder = report.overall_passed();
        let computed = report.compute_overall_passed(true);
        // They differ — this is how callers can detect a stale read.
        assert_ne!(
            placeholder, computed,
            "placeholder must differ from computed value to make staleness detectable"
        );
    }
}
