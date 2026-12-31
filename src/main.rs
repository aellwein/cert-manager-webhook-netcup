//! A cert-manager webhook that solves ACME DNS01 challenges for domains hosted at netcup.

mod solver;

use std::{env, io, io::IsTerminal};

use cert_manager_webhook::{BoxError, LogFormat, Serving, Webhook};
use cert_manager_webhook_netcup::netcup;
use kube::Client;
use rustls::crypto::aws_lc_rs;
use tracing::{Level, info};

use crate::solver::NetcupSolver;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let serving = Serving::from_args(env::args().skip(1))?;
    init_logging(&serving);
    // The image build says which tag and commit it builds.
    info!(
        version = option_env!("VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
        commit = option_env!("COMMIT").unwrap_or("unknown"),
        "starting cert-manager-webhook-netcup"
    );
    let group = env::var("GROUP_NAME")
        .ok()
        .filter(|name| !name.is_empty())
        .ok_or("GROUP_NAME must be specified")?
        .parse()?;
    // For `reqwest`, which leaves the choice to the application.
    let _ = aws_lc_rs::default_provider().install_default();
    let client = Client::try_default().await?;
    Webhook::new(group, client.clone())
        .solver(NetcupSolver::new(client)?)?
        .run(serving)
        .await?;
    Ok(())
}

/// Logs as `-v` and `--logging-format` ask.
fn init_logging(serving: &Serving) {
    let level = match serving.verbosity {
        0..=3 => Level::INFO,
        4..=5 => Level::DEBUG,
        _ => Level::TRACE,
    };
    let log = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(io::stdout().is_terminal());
    match serving.log_format {
        LogFormat::Text => log.init(),
        LogFormat::Json => log.json().init(),
    }
}
