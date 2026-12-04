// TODO: CLI entry point. Parse args with clap, then dispatch to grid::cli.

fn main() {
    if let Err(error) = grid::cli::run() {
        eprintln!("grid: {error:#}");
        std::process::exit(1);
    }
}