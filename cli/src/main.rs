use clap::{Parser, Subcommand};

mod key;
mod make;
mod ota;
mod sh;
mod tools;
mod utils;

/// The static Linux build: musl's own allocator is slow with many threads.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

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
    /// Build a source ROM for a target device
    Make(make::MakeArgs),
    /// Zip that rewrites only some logical partitions of one slot (no super metadata change)
    OtaZip(ota::OtaZipArgs),
    /// Your key for encrypted (tbp) release zips
    Key {
        #[command(subcommand)]
        cmd: key::KeyCommand,
    },
    /// External tools the recipe scripts run (APKEditor, apktool, smali, java, ...)
    Tools {
        #[command(subcommand)]
        cmd: tools::ToolsCommand,
    },
}

fn main() {
    let cli = Cli::parse();
    let r = match cli.command {
        Command::Utils { tool } => utils::run(tool, cli.json),
        Command::Make(a) => make::run(a, cli.json),
        Command::Key { cmd } => key::run(cmd, cli.json),
        Command::OtaZip(a) => ota::run(a, cli.json),
        Command::Tools { cmd } => tools::run(cmd, cli.json),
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
