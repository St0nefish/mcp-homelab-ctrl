//! `hlctrl changelog search`: the CLI edge of `homelab_changelog_search`.
//!
//! The wiki client, the validated values and the result are
//! `hlctrl_core::changelog::search`, shared with the MCP tool; this module
//! reads the same environment (`HOMELAB_MCP_WIKI_URL`, and
//! `HOMELAB_MCP_WIKI_TOKEN` or its `_FILE`) and runs the search. Unset, the
//! command answers from the keyword fallback as the tool does
//! (`not_configured`).

use anyhow::Context;
use hlctrl_core::changelog::search::{ChangelogSearchFilter, Setup, WikiSearch, keyword_search};
use hlctrl_core::config::Config;
use hlctrl_core::types::{ChangelogSearchResult, DegradedReason};

/// The wiki as the environment configures it: the client, or none.
pub struct WikiEnv {
    pub wiki: Option<WikiSearch>,
}

impl WikiEnv {
    /// No wiki.
    #[cfg(test)]
    pub fn unconfigured() -> Self {
        Self { wiki: None }
    }

    /// Read the configuration from the environment.
    ///
    /// # Errors
    ///
    /// A token source that is unusable or a value that is set but invalid.
    pub fn from_env() -> anyhow::Result<Self> {
        Ok(
            match WikiSearch::from_env().context("invalid changelog-search configuration")? {
                Setup::Enabled(w) => Self { wiki: Some(w) },
                Setup::Disabled { missing } => {
                    if let Some(w) = half_configured_warning(&missing) {
                        eprintln!("{w}");
                    }
                    Self { wiki: None }
                }
            },
        )
    }
}

/// The stderr warning for a wiki with exactly one of its two variables set
/// (`missing` is what [`Setup::Disabled`] names), so a typo does not pass as
/// "no wiki". With both unset there is nothing to warn about.
fn half_configured_warning(missing: &[&str]) -> Option<String> {
    match missing {
        [one] => Some(format!(
            "warning: the changelog search wiki is half-configured, {one} is not set; \
             answering from the keyword fallback"
        )),
        _ => None,
    }
}

/// The arguments of `hlctrl changelog search`, as typed.
pub struct SearchArgs {
    pub query: String,
    pub node: Option<String>,
    pub tag: Option<String>,
    pub since: Option<String>,
    pub limit: Option<usize>,
}

/// Validate `args` (nothing is read or sent for a refused value), then
/// search through `env`'s wiki.
///
/// # Errors
///
/// The [`HlError`] of a refused value or of the search, kept as the cause.
/// An unconfigured wiki is not an error: the keyword fallback answers.
pub async fn run(
    cfg: &Config,
    env: &WikiEnv,
    args: SearchArgs,
) -> anyhow::Result<ChangelogSearchResult> {
    let filter =
        ChangelogSearchFilter::new(args.query, args.node, args.tag, args.since, args.limit)?;
    let Some(wiki) = &env.wiki else {
        return Ok(keyword_search(cfg, &filter, DegradedReason::NotConfigured)?);
    };
    Ok(wiki.search(cfg, &filter).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::HlError;
    use hlctrl_core::changelog::search::fake::{self, FakeWiki};
    use hlctrl_core::changelog::search::{TOKEN_VAR, URL_VAR};

    fn args(query: &str) -> SearchArgs {
        SearchArgs {
            query: query.into(),
            node: None,
            tag: None,
            since: None,
            limit: None,
        }
    }

    fn seeded() -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = Config::with_state_root(dir.path());
        std::fs::create_dir_all(cfg.changes_dir()).expect("changes dir");
        std::fs::write(
            cfg.changes_dir().join("2026-06-01-traefik.md"),
            "---\ndate: \"2026-06-01\"\nsummary: \"Traefik 443 broke\"\nnodes: []\n\
             tags: [\"net\"]\nissues: []\n---\n",
        )
        .expect("entry");
        (dir, cfg)
    }

    fn hl(e: &anyhow::Error) -> &HlError {
        e.downcast_ref::<HlError>().expect("an HlError")
    }

    #[test]
    fn a_half_configured_wiki_is_warned_about_naming_the_missing_variable() {
        let w = half_configured_warning(&[TOKEN_VAR]).expect("warns");
        assert!(w.contains(TOKEN_VAR) && !w.contains(URL_VAR), "{w}");
        assert!(half_configured_warning(&[URL_VAR, TOKEN_VAR]).is_none());
        assert!(half_configured_warning(&[]).is_none());
    }

    #[tokio::test]
    async fn an_unconfigured_wiki_is_answered_by_keyword_naming_the_variables() {
        let (_d, cfg) = seeded();
        let out = run(&cfg, &WikiEnv::unconfigured(), args("traefik"))
            .await
            .expect("keyword answer");
        assert_eq!(out.count, 1);
        assert_eq!(out.hits[0].file, "changes/2026-06-01-traefik.md");
        assert!(out.hits[0].score.is_none());
        let d = out.degraded.expect("degraded");
        assert_eq!(d.reason, DegradedReason::NotConfigured);
        assert!(
            d.message.contains(URL_VAR) && d.message.contains(TOKEN_VAR),
            "{}",
            d.message
        );
        // A refused value is still refused before anything is answered.
        let e = run(&cfg, &WikiEnv::unconfigured(), args("  "))
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_refused_value_sends_no_request() {
        let (_d, cfg) = seeded();
        let wiki = FakeWiki::start().await;
        let env = WikiEnv {
            wiki: Some(wiki.wiki()),
        };
        for bad in [
            SearchArgs {
                node: Some("apo*".into()),
                ..args("x")
            },
            SearchArgs {
                since: Some("2026-13-45".into()),
                ..args("x")
            },
            SearchArgs {
                limit: Some(51),
                ..args("x")
            },
            args(&"x".repeat(4097)),
            args("  "),
        ] {
            let e = run(&cfg, &env, bad).await.unwrap_err();
            assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        }
        assert!(wiki.requests().is_empty());
    }

    #[tokio::test]
    async fn a_search_resolves_hits_against_the_local_changelog() {
        let (_d, cfg) = seeded();
        let wiki = FakeWiki::start().await;
        wiki.set_reply(fake::rows(&[
            ("changes/2026-06-01-traefik.md", 0.9, "port 443 closed"),
            ("changes/2026-01-01-gone.md", 0.8, "not in the local clone"),
        ]));
        let env = WikiEnv {
            wiki: Some(wiki.wiki()),
        };
        let out = run(
            &cfg,
            &env,
            SearchArgs {
                tag: Some("net".into()),
                limit: Some(5),
                ..args("traefik 443")
            },
        )
        .await
        .expect("search");
        assert_eq!(out.count, 1);
        assert_eq!(out.hits[0].file, "changes/2026-06-01-traefik.md");
        assert_eq!(out.hits[0].summary, "Traefik 443 broke");
        assert_eq!(out.hits[0].snippet, "port 443 closed");
        assert_eq!(wiki.requests().len(), 1);
    }

    #[tokio::test]
    async fn a_wiki_that_is_down_is_answered_from_the_keyword_fallback() {
        let (_d, cfg) = seeded();
        let refused = fake::refused_base();
        let env = WikiEnv {
            wiki: Some(fake::client(&refused.base(), "s3cret")),
        };
        let out = run(&cfg, &env, args("traefik")).await.expect("degraded");
        assert_eq!(out.count, 1);
        assert_eq!(out.hits[0].file, "changes/2026-06-01-traefik.md");
        assert!(out.hits[0].score.is_none());
        let d = out.degraded.expect("marked degraded");
        assert_eq!(d.reason, hlctrl_core::types::DegradedReason::Unreachable);
    }

    #[tokio::test]
    async fn a_failing_wiki_keeps_its_typed_error() {
        let (_d, cfg) = seeded();
        let wiki = FakeWiki::start().await;
        let env = WikiEnv {
            wiki: Some(fake::client(&wiki.base, "wrong")),
        };
        let e = run(&cfg, &env, args("x")).await.unwrap_err();
        let body = crate::node_cmds::error_json(&e);
        assert_eq!(body["error"], "wiki", "{body}");
        assert_eq!(body["kind"], "unauthorized", "{body}");
        assert!(!body.to_string().contains("wrong"), "{body}");
    }
}
