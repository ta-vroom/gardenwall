use anyhow::Result;
use clap::Parser;
use routerd::{
    cli::{run_ctl, run_serve, run_validate, Cli, Commands},
    dataplane::{MockDataplane, RealDataplane},
    frr::render_frr_config,
    nftables::render_nftables_script,
    types::DataplaneBackend,
};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve(args) => {
            let backend: Arc<dyn DataplaneBackend> = if args.mock {
                Arc::new(MockDataplane::new())
            } else {
                Arc::new(RealDataplane::new(
                    args.ebpf_obj.clone(),
                    args.bpf_pin_path.clone(),
                    args.frr_dir.clone(),
                )?)
            };
            run_serve(args, backend).await
        }
        Commands::Validate(args) => {
            run_validate(args, render_frr_config, render_nftables_script)
        }
        Commands::Ctl(args) => run_ctl(args).await,
    }
}
