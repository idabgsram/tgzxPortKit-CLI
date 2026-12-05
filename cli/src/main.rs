use clap::{Parser, Subcommand};

mod sh;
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
    /// Run a recipe script on the built-in shell
    Sh(sh::ShArgs),
}

fn main() {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Utils { tool } => utils::run(tool, cli.json),
        Command::Sh(a) => match sh::run(a, cli.json) {
            Ok(0) => Ok(()),
            Ok(code) => std::process::exit(code),
            Err(e) => Err(e),
        },
    };
    if let Err(e) = r {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
