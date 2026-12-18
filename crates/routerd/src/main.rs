use anyhow::Result;
use clap::Parser;
use routerd::{
    cli::{run_ctl, run_serve_with_updates, run_validate, Cli, Commands},
    dataplane::{MockDataplane, RealDataplane},
    frr::render_frr_config,
    nftables::render_nftables_script,
    types::DataplaneBackend,
    updates::{MockUpdateBackend, RealUpdateBackend, UpdateBackend},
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
        Commands::PublishDdns => routerd::network::access::publish_ddns().await,
        Commands::Serve(args) => {
            let (backend, update_backend): (Arc<dyn DataplaneBackend>, Arc<dyn UpdateBackend>) =
                if args.mock {
                    (
                        Arc::new(MockDataplane::new()),
                        Arc::new(MockUpdateBackend::with_dirs(
                            Some(args.plugins_dir.clone()),
                            args.ui_dir.clone(),
                        )),
                    )
                } else {
                    (
                        Arc::new(RealDataplane::new(
                            args.ebpf_obj.clone(),
                            args.bpf_pin_path.clone(),
                            args.frr_dir.clone(),
                        )?),
                        Arc::new(RealUpdateBackend::default_paths(
                            args.plugins_dir.clone(),
                            args.ui_dir.clone(),
                        )),
                    )
                };
            run_serve_with_updates(*args, backend, update_backend).await
        }
        Commands::Validate(args) => run_validate(args, render_frr_config, render_nftables_script),
        Commands::Ctl(args) => run_ctl(args).await,
    }
}
