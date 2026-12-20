//! Binario `fe-cli` (ver la documentación del crate).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    // Logs a stderr, solo con CUFE, NIT, método, estado y código (los
    // campos que emite fe-dian). Nivel con RUST_LOG (por omisión `info`).
    let filtro = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filtro)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let cli = fe_cli::Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("fe-cli: runtime: {e}");
            return ExitCode::from(2);
        }
    };
    match rt.block_on(fe_cli::ejecutar(cli)) {
        Ok(r) => ExitCode::from(r.codigo),
        Err(e) => {
            eprintln!("fe-cli: {e}");
            ExitCode::from(2)
        }
    }
}
