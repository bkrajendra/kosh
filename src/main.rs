use clap::Parser;
use ldap_explorer::{build_app, config::Config, state::AppState};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let config = Config::parse();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    if let Err(msg) = config.validate_bind() {
        tracing::error!("{msg}");
        std::process::exit(2);
    }
    if !config.host.is_loopback() {
        tracing::warn!("listening on {} with plain HTTP and plain LDAP; use only on a trusted network", config.host);
    }

    let addr = std::net::SocketAddr::new(config.host, config.port);
    let state = AppState::new(config);
    state.spawn_sweeper();
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("cannot listen on {addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!("LDAP Explorer listening on http://{addr}");
    axum::serve(listener, build_app(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .expect("server error");
}
