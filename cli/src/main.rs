use clap::{Parser, Subcommand};

mod utils;

#[derive(Parser)]
#[command(name = "tgzx", version, about = "Android ROM porting toolkit")]
struct Cli {
    /// Machine-readable output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Built-in image tools
    Utils {
        #[command(subcommand)]
        tool: utils::UtilsCommand,
    },
}

fn main() {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Utils { tool } => utils::run(tool, cli.json),
    };
    if let Err(e) = r {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
