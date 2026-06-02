mod server;

use anyhow::Context;
use axum::{Router, extract::Request, http::StatusCode, middleware, response::Response};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use server::HomelabMcpServer;
use subtle::ConstantTimeEq;
use tracing::{error, info};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("homelab_ctl_mcp=info".parse().unwrap())
                .add_directive("rmcp=warn".parse().unwrap()),
        )
        .init();

    let port: u16 = std::env::var("HOMELAB_MCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);

    let token = std::env::var("HOMELAB_MCP_TOKEN").ok();
    if token.is_none() {
        error!(
            "HOMELAB_MCP_TOKEN is not set — auth is DISABLED. \
             Binding to loopback (127.0.0.1) only. \
             Set HOMELAB_MCP_TOKEN for any non-local deployment."
        );
    }

    let cfg = hl_core::Config::from_env();
    info!(inventory = %cfg.inventory_path.display(), "loaded config");

    // Build the MCP service.
    // StreamableHttpService::new takes a factory fn, a session manager, and config.
    let mcp_config = StreamableHttpServerConfig::default().with_allowed_hosts([
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "0.0.0.0".to_string(),
        format!("0.0.0.0:{port}"),
        format!("localhost:{port}"),
    ]);

    let cfg_for_factory = cfg.clone();
    let mcp_service: StreamableHttpService<HomelabMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(HomelabMcpServer::new(cfg_for_factory.clone())),
            Default::default(),
            mcp_config,
        );

    // Auth middleware: check Authorization: Bearer <token> or X-Homelab-Token header.
    let token_clone = token.clone();
    let auth_layer = middleware::from_fn(move |req: Request, next: middleware::Next| {
        let token = token_clone.clone();
        async move {
            if let Some(expected) = &token {
                let provided = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .map(str::to_owned)
                    .or_else(|| {
                        req.headers()
                            .get("x-homelab-token")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    });

                match provided {
                    Some(t) if bool::from(t.as_bytes().ct_eq(expected.as_bytes())) => {
                        next.run(req).await
                    }
                    _ => Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(axum::body::Body::from(
                            r#"{"error":"unauthorized","message":"missing or invalid token"}"#,
                        ))
                        .unwrap_or_else(|_| {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(axum::body::Body::empty())
                                .unwrap()
                        }),
                }
            } else {
                // No token configured — allow all (local dev mode, already warned above).
                next.run(req).await
            }
        }
    });

    let app = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(auth_layer);

    let bind_addr = if token.is_some() {
        format!("0.0.0.0:{port}")
    } else {
        format!("127.0.0.1:{port}")
    };
    info!("homelab-ctl-mcp listening on {bind_addr}");

    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .with_context(|| format!("failed to bind {bind_addr}"))?;

    axum::serve(listener, app).await.context("server error")?;

    Ok(())
}
