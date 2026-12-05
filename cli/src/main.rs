use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "tgzx", version, about = "Android ROM porting toolkit")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Built-in image tools
    Utils {
        #[command(subcommand)]
        tool: UtilsCommand,
    },
}

#[derive(Subcommand)]
enum UtilsCommand {}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Command::Utils { tool } => match tool {},
    }
}
