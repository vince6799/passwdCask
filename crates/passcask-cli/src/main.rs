//! `passcask` CLI entry point.

use clap::Parser;
use std::path::PathBuf;

/// passCask — your passwords, locked in a cask.
#[derive(Debug, Parser)]
#[command(
    name = "passcask",
    version,
    about = "passCask — your passwords, locked in a cask",
    propagate_version = true
)]
struct Cli {
    /// Use an isolated home directory instead of the default config/data dirs.
    #[arg(long, global = true, value_name = "DIR", env = "PASSCASK_HOME")]
    home: Option<PathBuf>,

    /// Emit machine-readable JSON where supported.
    #[arg(long, global = true)]
    json: bool,

    /// Verbose diagnostics (never prints secrets).
    #[arg(long, short, global = true)]
    verbose: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    println!(
        "passcask {} (core {})",
        env!("CARGO_PKG_VERSION"),
        passcask_core::VERSION
    );
    let _ = (cli.home, cli.json, cli.verbose);
    Ok(())
}
