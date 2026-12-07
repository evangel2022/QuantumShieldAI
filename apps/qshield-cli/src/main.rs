// SPDX-License-Identifier: Apache-2.0
//! QuantumShield AI command-line client.
//!
//! Subcommands either run entirely offline (they need only the local crypto
//! core) or talk to a running daemon. Exit codes follow `sysexits.h` conventions
//! where it helps automation:
//!
//! | Code | Meaning                              |
//! |------|--------------------------------------|
//! | 0    | success                              |
//! | 1    | the check ran and reported a failure |
//! | 2    | usage error                          |
//! | 64   | daemon unreachable                   |
//! | 78   | configuration error                  |

mod client;
mod keyfile;
mod verify_audit;

use std::process::ExitCode;

use qshield_common::config::Config;
use qshield_common::error::format_error_chain;
use qshield_common::protocol::{HealthState, Request, Response};
use qshield_crypto_core::inventory;

use client::DaemonClient;

const EX_USAGE: u8 = 64;
const EX_CONFIG: u8 = 78;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("qshield: cannot start runtime: {}", format_error_chain(&e));
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(run(&args))
}

async fn run(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("version" | "--version" | "-V") => {
            println!(
                "qshield {} (protocol v{})",
                qshield_common::VERSION,
                qshield_common::PROTOCOL_VERSION
            );
            ExitCode::SUCCESS
        }
        Some("help" | "--help" | "-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some("pqc") => cmd_pqc(),
        Some("verify-audit") => {
            let code = verify_audit::run(&args[1..]).await;
            ExitCode::from(code)
        }
        Some("health") => cmd_health().await,
        Some("status") => cmd_status().await,
        Some("logs") => cmd_logs(args.get(1).map_or(20, |s| s.parse().unwrap_or(20))).await,
        Some(other) => {
            eprintln!("qshield: unknown subcommand {other:?}");
            eprintln!("Try 'qshield help'.");
            ExitCode::from(EX_USAGE)
        }
    }
}

fn print_help() {
    println!(
        "QuantumShield AI command-line client {}\n",
        qshield_common::VERSION
    );
    println!("USAGE:");
    println!("    qshield <SUBCOMMAND>\n");
    println!("SUBCOMMANDS:");
    println!("    health          Query a running daemon's subsystem health (exit 1 if unhealthy)");
    println!("    status          Show daemon runtime counters");
    println!("    logs [N]        Show the N most recent daemon log records (default 20)");
    println!("    pqc             List cryptographic primitives built into this binary (offline)");
    println!(
        "    verify-audit    Independently verify the audit hash chain (read-only; exit 0/1/2/3)"
    );
    println!("    version         Print version information");
    println!("    help            Print this message\n");
    println!("NOTE:");
    println!(
        "    Daemon commands connect to QSHIELD_BIND_ADDR (default {}).",
        qshield_common::DEFAULT_BIND_ADDR
    );
    println!("    The daemon must already be running.");
}

/// Lists primitives without contacting the daemon: this is a local, factual
/// report of what was compiled into the CLI binary.
fn cmd_pqc() -> ExitCode {
    println!(
        "{:<14} {:<24} {:<16} {:>6} {:>6} {:>6}  VALIDATION",
        "ALGORITHM", "STANDARD", "CATEGORY", "PK", "SK", "CT/SIG"
    );
    println!("{}", "-".repeat(100));
    for a in inventory::inventory() {
        println!(
            "{:<14} {:<24} {:<16} {:>6} {:>6} {:>6}  {}",
            a.name,
            a.standard,
            a.security_category,
            a.public_key_bytes,
            a.secret_key_bytes,
            a.signature_or_ciphertext_bytes,
            a.validation.as_str()
        );
    }
    println!();
    println!("PK/SK are the exported public/secret key encodings; for symmetric");
    println!("primitives PK is the nonce and SK is the raw key length.");
    println!("Validation shows the NIST/RFC vectors executed in this build's test suite");
    println!("(crates/crypto-core/tests). These are RustCrypto implementations, not a");
    println!("FIPS-validated cryptographic module.");
    ExitCode::SUCCESS
}

async fn connect() -> Result<DaemonClient, ExitCode> {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("qshield: configuration error: {}", format_error_chain(&e));
            return Err(ExitCode::from(EX_CONFIG));
        }
    };
    let addr = cfg.bind_addr.to_string();
    match DaemonClient::connect(&addr, "qshield-cli").await {
        Ok(c) => Ok(c),
        Err(e) => {
            eprintln!(
                "qshield: cannot reach daemon at {addr}: {}",
                format_error_chain(&e)
            );
            eprintln!("qshield: start it with 'qshield-daemon' or check QSHIELD_BIND_ADDR.");
            Err(ExitCode::from(EX_USAGE))
        }
    }
}

async fn cmd_health() -> ExitCode {
    let mut client = match connect().await {
        Ok(c) => c,
        Err(code) => return code,
    };
    let response = match client.request(Request::Health).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("qshield: health request failed: {}", format_error_chain(&e));
            return ExitCode::FAILURE;
        }
    };
    let report = match response {
        Response::Health(r) => r,
        Response::Error { code, message } => {
            eprintln!("qshield: daemon error {code}: {message}");
            return ExitCode::FAILURE;
        }
        other => {
            eprintln!("qshield: unexpected response: {other:?}");
            return ExitCode::FAILURE;
        }
    };

    println!("OVERALL: {}", report.state.as_str().to_uppercase());
    println!("{:<12} {:<10} DETAIL", "COMPONENT", "STATE");
    println!("{}", "-".repeat(90));
    for c in &report.components {
        println!("{:<12} {:<10} {}", c.name, c.state.as_str(), c.detail);
    }
    println!();
    println!("Uptime: {}s", report.uptime_seconds);

    // Exit 1 when the aggregate is unhealthy so scripts can gate on it.
    // Degraded is a conscious, documented Phase 1 state and does not fail.
    match report.state {
        HealthState::Unhealthy => ExitCode::FAILURE,
        HealthState::Healthy | HealthState::Degraded => ExitCode::SUCCESS,
    }
}

async fn cmd_status() -> ExitCode {
    let mut client = match connect().await {
        Ok(c) => c,
        Err(code) => return code,
    };
    match client.request(Request::Status).await {
        Ok(Response::Status(s)) => {
            println!("version           {}", s.version);
            println!("protocol_version  {}", s.protocol_version);
            println!("bind_addr         {}", s.bind_addr);
            println!("uptime_seconds    {}", s.uptime_seconds);
            println!(
                "connections       {} accepted, {} active",
                s.connections_accepted, s.active_connections
            );
            println!(
                "requests          {} served, {} rejected",
                s.requests_served, s.requests_rejected
            );
            println!("log_buffer        {} entries", s.log_buffer_entries);
            ExitCode::SUCCESS
        }
        Ok(Response::Error { code, message }) => {
            eprintln!("qshield: daemon error {code}: {message}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("qshield: unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("qshield: status request failed: {}", format_error_chain(&e));
            ExitCode::FAILURE
        }
    }
}

async fn cmd_logs(limit: u32) -> ExitCode {
    let mut client = match connect().await {
        Ok(c) => c,
        Err(code) => return code,
    };
    match client.request(Request::RecentLogs { limit }).await {
        Ok(Response::RecentLogs { entries }) => {
            if entries.is_empty() {
                println!("(no log records buffered yet)");
            }
            for e in entries {
                println!(
                    "{} {:<5} {}: {}",
                    e.timestamp_millis, e.level, e.target, e.message
                );
            }
            ExitCode::SUCCESS
        }
        Ok(Response::Error { code, message }) => {
            eprintln!("qshield: daemon error {code}: {message}");
            ExitCode::FAILURE
        }
        Ok(other) => {
            eprintln!("qshield: unexpected response: {other:?}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("qshield: logs request failed: {}", format_error_chain(&e));
            ExitCode::FAILURE
        }
    }
}
