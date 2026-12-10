//! Standalone `uncentral-ctl` executable delegating to [`uncentral_cli::run_from_env`].

fn main() -> anyhow::Result<()> {
    uncentral_cli::run_from_env()
}
