#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use racal_server_rust::commands::Deps;
use racal_server_rust::config::{self, Action};
use racal_server_rust::error::{Error, Result};
use racal_server_rust::logging;
use racal_server_rust::random::SecureRandom;
use racal_server_rust::server::Server;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = match config::load(&args) {
        Ok(action) => action,
        Err(error) => {
            logging::error_always("racal.server", &format!("service exited with error: {error}"));
            return ExitCode::FAILURE;
        }
    };
    match run(action).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            logging::error("racal.server", &format!("service exited with error: {error}"));
            ExitCode::FAILURE
        }
    }
}

async fn run(action: Action) -> Result<()> {
    match action {
        Action::Help => {
            print_help();
            Ok(())
        }
        Action::Version => {
            println!("racal-server-rust {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Action::Run(config) => {
            let config::Config {
                server,
                logging: log_config,
                keys,
            } = config;
            logging::init(log_config.level, server.worker_id);
            let deps = Deps::new(Arc::new(keys), Arc::new(SecureRandom));
            let server = Server::bind(server, deps)?;

            #[cfg(unix)]
            let mut terminate = tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::terminate(),
            )
            .map_err(|error| Error::io(format!("cannot install signal handler: {error}")))?;

            server
                .run(async {
                    #[cfg(unix)]
                    tokio::select! {
                        _ = terminate.recv() => {},
                        _ = tokio::signal::ctrl_c() => {},
                    }
                    #[cfg(not(unix))]
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
        }
    }
}

fn print_help() {
    println!(
        "racal-server-rust {}\n\
         \n\
         Usage: racal-server-rust [OPTIONS]\n\
         \n\
         Options:\n\
           --config <PATH>       TOML configuration file (or HSM_CONFIG)\n\
           --listen <ADDR>       listen address (or HSM_LISTEN)\n\
           --timeout <SECONDS>   per-round read/write deadline (or HSM_TIMEOUT_SECONDS)\n\
           --head-length <N>     raw request/response header length (or HSM_HEAD_LENGTH)\n\
           --max-connections <N>  active connection limit (or HSM_MAX_CONNECTIONS)\n\
           --backlog <N>           TCP listen backlog (or HSM_BACKLOG)\n\
           --worker-id <0..1023>   Snowflake worker ID (default 2, or HSM_WORKER_ID)\n\
           --log-level <LEVEL>     log level: trace/debug/info/warn/error/off (default info, or HSM_LOG_LEVEL)\n\
           -h, --help              print this help\n\
           -V, --version           print the version\n\
         \n\
         Master keys are read from the config file or HSM_MASTER_KEY_000,\n\
         HSM_MASTER_KEY_001, HSM_MASTER_KEY_002, HSM_MASTER_KEY_003,\n\
         HSM_MASTER_KEY_008 and HSM_MASTER_KEY_00A.",
        env!("CARGO_PKG_VERSION")
    );
}
