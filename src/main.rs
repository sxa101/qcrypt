mod cli;
mod crypto;
mod error;
mod format;

use clap::Parser;
use cli::{Cli, Commands};
use console::style;

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Keygen {
            key_type,
            security_level,
            output,
            password,
            format,
        } => cli::keygen::handle_keygen(&key_type, security_level, &output, password, &format),

        Commands::Encrypt {
            input,
            output,
            key,
            sign,
            cipher,
            security_level,
            delete,
        } => cli::encrypt::handle_encrypt(
            &input,
            output.as_deref(),
            &key,
            sign.as_deref(),
            &cipher,
            security_level,
            delete,
        ),

        Commands::Decrypt {
            input,
            output,
            key,
            verify,
            force,
            delete,
        } => cli::decrypt::handle_decrypt(
            &input,
            output.as_deref(),
            &key,
            verify.as_deref(),
            force,
            delete,
        ),
    };

    if let Err(e) = result {
        eprintln!("{} {}", style("Error:").red().bold(), e);
        std::process::exit(1);
    }
}
