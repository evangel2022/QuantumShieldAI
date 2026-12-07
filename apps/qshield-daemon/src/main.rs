// SPDX-License-Identifier: Apache-2.0
//! QuantumShield AI security daemon.
//!
//! Startup order is deliberate:
//!
//! 1. Load and validate configuration (fail closed).
//! 2. Install logging with secret redaction.
//! 3. Build shared state.
//! 4. Serve until `Ctrl-C` or SIGTERM.
//!
//! Any failure before step 4 exits non-zero with a redacted, single-line
//! diagnostic. Secrets are never printed, not even on a configuration error.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use qshield_common::config::Config;
use qshield_common::error::format_error_chain;
use qshield_common::logging::{self, LogRing};
use qshield_daemon::{health, serve, DaemonState};
use tokio::sync::watch;
use tracing::{error, info, warn};

/// Number of log records retained for the TUI's Overview and Audit pages.
const LOG_RING_CAPACITY: usize = 2_000;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!(
                "qshield-daemon: cannot start async runtime: {}",
                format_error_chain(&e)
            );
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run())
}

async fn run() -> ExitCode {
    // 1. Configuration (fail closed, before anything else observes the process).
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "qshield-daemon: configuration error: {}",
                format_error_chain(&e)
            );
            eprintln!("qshield-daemon: see .env.example for the supported variables");
            return ExitCode::from(78); // EX_CONFIG
        }
    };

    // 2. Logging.
    let ring = match LogRing::new(LOG_RING_CAPACITY) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("qshield-daemon: {}", format_error_chain(&e));
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = logging::init(config.environment, &config.log_filter, Some(ring.clone())) {
        eprintln!("qshield-daemon: {}", format_error_chain(&e));
        return ExitCode::FAILURE;
    }

    info!(
        version = qshield_common::VERSION,
        protocol_version = qshield_common::PROTOCOL_VERSION,
        bind_addr = %config.bind_addr,
        environment = ?config.environment,
        "QuantumShield AI daemon starting"
    );

    // 3. Persistence (Batch 0). A configured-but-unsafe URL is a hard startup
    //    failure: the daemon must never run as a superuser (taskbook §3.1).
    let db_handle = if config.database_url.is_empty() {
        info!("DATABASE_URL not configured; persistence is not in the request path");
        None
    } else {
        match qshield_daemon::db::init_from_url(Some(config.database_url.expose())) {
            qshield_daemon::db::DatabaseInit::Ready(handle) => {
                // Perform the session identity check now, so a wrong role fails
                // before the daemon starts serving requests.
                match qshield_daemon::db::DatabaseHandle::connect_pool(handle).await {
                    Ok(h) => {
                        info!(database = %h.summary(), "persistence configured");
                        Some(h)
                    }
                    Err(e) => {
                        error!(error = %format_error_chain(&e), "datastore rejected");
                        return ExitCode::from(78); // EX_CONFIG
                    }
                }
            }
            qshield_daemon::db::DatabaseInit::NotConfigured => None,
            qshield_daemon::db::DatabaseInit::Refused(e) => {
                error!(
                    error = %format_error_chain(&e),
                    "refusing unsafe DATABASE_URL; the daemon must connect as a \
                     least-privilege role"
                );
                return ExitCode::from(78); // EX_CONFIG
            }
        }
    };

    // 4. State.
    // 4. Feature layer (B8). Wired only when persistence is available, because
    //    the audit chain, gateway counter persistence and vault all need it.
    let state = match &db_handle {
        Some(db) => {
            let vault_root = std::env::var("QSHIELD_VAULT_DIR")
                .unwrap_or_else(|_| "/var/lib/qshield/vault".to_owned());
            match qshield_daemon::features::build(&vault_root) {
                Ok(mut features) => {
                    info!(
                        rules = features.policy.rule_count(),
                        agents = features.agents.len(),
                        vault = %vault_root,
                        "feature layer initialised (default deny, egress disabled)"
                    );
                    // UAT ENHANCEMENT-002: optional demo allow rule.
                    //
                    // The daemon runs DEFAULT-DENY. Without an allow rule every
                    // gateway request is refused at the policy stage, so the later
                    // gates (security inspection, rate limit, egress) are never
                    // reached and the UAT user cannot observe them.
                    //
                    // Setting QSHIELD_UAT_ALLOW_GATEWAY=1 installs the same demo
                    // allow rule the integration tests use. It is OFF by default and
                    // grants nothing beyond `provider:stub`, so egress gate and
                    // provider hoisting still apply.
                    if std::env::var("QSHIELD_UAT_ALLOW_GATEWAY").ok().as_deref() == Some("1") {
                        match features.install_demo_allow_rule() {
                            Ok(()) => info!(
                                rules = features.policy.rule_count(),
                                "UAT demo allow rule installed (provider:stub only)"
                            ),
                            Err(e) => {
                                warn!(error = %e, "UAT demo allow rule could not be installed")
                            }
                        }
                    }

                    // UAT ENHANCEMENT-002: optional rotation on startup.
                    // Setting QSHIELD_UAT_ROTATE_CREDENTIAL=1 revokes the current demo
                    // credential and mints a new one before the daemon serves any
                    // request. This is the only recovery path for a lost credential:
                    // there is no API that returns a previously issued token.
                    if std::env::var("QSHIELD_UAT_ROTATE_CREDENTIAL")
                        .ok()
                        .as_deref()
                        == Some("1")
                    {
                        match features.rotate_demo_credential() {
                            Ok(_) => info!(
                                agent = qshield_daemon::features::DEMO_AGENT_ID,
                                "demo credential rotated; previous token revoked immediately"
                            ),
                            Err(e) => warn!(error = %e, "demo credential rotation failed; \
                                             previous token remains valid"),
                        }
                    }

                    // UAT ENHANCEMENT-002: one-time demo credential display.
                    // The token is written to a TTY ONLY (when explicitly enabled),
                    // never to a log stream. See `uat_credential` for the design.
                    match features.announce_demo_credential() {
                        qshield_daemon::uat_credential::DeliveryOutcome::Shown => {
                            info!(
                                agent = qshield_daemon::features::DEMO_AGENT_ID,
                                "demo credential shown once on the terminal (not logged)"
                            );
                        }
                        qshield_daemon::uat_credential::DeliveryOutcome::NotATty => {
                            info!(
                                "demo credential delivery requested but stdout is not a TTY; \
                                 nothing was shown (this is the normal `docker logs` case)"
                            );
                        }
                        qshield_daemon::uat_credential::DeliveryOutcome::WriteFailed => {
                            warn!("demo credential delivery failed; nothing was shown")
                        }
                        qshield_daemon::uat_credential::DeliveryOutcome::Disabled => {}
                    }

                    // Restart path: load the persisted audit signing key (or create
                    // the very first one). Without this the daemon would sign with a
                    // throwaway key and history would stop verifying.
                    match features.init_audit_signing(db.pool()).await {
                        Ok(()) if features.audit_signing_available() => {
                            info!(
                                key_id = features.audit_key_id().unwrap_or("?"),
                                "audit signing ready"
                            );
                        }
                        Ok(()) => {
                            warn!(
                                "audit signing UNAVAILABLE; audit appends will be refused \
                                 rather than written unsigned"
                            );
                        }
                        Err(e) => {
                            warn!(error = %e, "audit signing initialisation failed");
                        }
                    }
                    // Restart path: re-open vault models via the host KEK.
                    match features.recover_vault(db.pool()).await {
                        Ok((opened, refused)) if opened > 0 || refused > 0 => {
                            info!(opened, refused, "vault recovery complete");
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(error = %e, "vault recovery failed; vault stays unopened");
                        }
                    }
                    DaemonState::new(config.bind_addr, ring)
                        .with_features(std::sync::Arc::new(features), db.pool().clone())
                }
                Err(e) => {
                    error!(error = %e, "feature layer initialisation failed");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => {
            warn!(
                "no database; feature layer not initialised (status endpoints report unavailable)"
            );
            DaemonState::new(config.bind_addr, ring)
        }
    };

    // Report the aggregated health once at startup so operators can see the
    // honest state immediately, including the database component. The database
    // probe performs a real round trip when persistence is configured.
    let startup_health = health::collect_with_db(&state, state.uptime(), db_handle.as_ref());
    info!(
        state = startup_health.state.as_str(),
        components = startup_health.components.len(),
        "initial health assessment"
    );
    for component in &startup_health.components {
        info!(
            component = %component.name,
            state = component.state.as_str(),
            detail = %component.detail,
            "component health"
        );
    }

    // 4. Serve until a shutdown signal arrives.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = match serve(state, shutdown_rx).await {
        Ok(h) => h,
        Err(e) => {
            error!(error = %format_error_chain(&e), "cannot start server");
            return ExitCode::FAILURE;
        }
    };

    info!(addr = %handle.local_addr(), "daemon ready");

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        let shutdown_tx = shutdown_tx.clone();
        if let Err(e) = tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            stop.store(true, Ordering::SeqCst);
            let _ = shutdown_tx.send(true);
        })
        .await
        {
            error!("shutdown watcher failed: {e}");
        }
    }

    let _ = shutdown_tx.send(true);
    match handle.wait().await {
        Ok(()) => {
            info!("daemon stopped cleanly");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!(error = %format_error_chain(&e), "daemon stopped with an error");
            ExitCode::FAILURE
        }
    }
}

/// Resolves when the process is asked to stop (`Ctrl-C` or SIGTERM).
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
