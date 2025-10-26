pub mod keygen;
pub mod encrypt;
pub mod decrypt;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "qcrypt")]
#[command(author = "Quantum Crypto Team")]
#[command(version = "0.1.0")]
#[command(about = "Quantum-resistant encryption CLI using NIST-approved PQC algorithms", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Generate quantum-resistant key pairs
    Keygen {
        /// Algorithm type: kem or signing
        #[arg(short = 't', long, value_name = "TYPE")]
        key_type: String,

        /// Security level: 1 (AES-128), 3 (AES-192), or 5 (AES-256)
        #[arg(short = 's', long, default_value = "3")]
        security_level: u8,

        /// Output file path (without extension)
        #[arg(short, long, value_name = "PATH")]
        output: String,

        /// Encrypt private key with password
        #[arg(short, long)]
        password: bool,

        /// Output format: pem, json
        #[arg(short = 'f', long, default_value = "json")]
        format: String,
    },

    /// Encrypt a file
    Encrypt {
        /// Input file path
        #[arg(value_name = "INPUT")]
        input: String,

        /// Output file path (defaults to INPUT.qcrypt)
        #[arg(value_name = "OUTPUT")]
        output: Option<String>,

        /// Recipient's public key file
        #[arg(short, long, value_name = "KEY_FILE")]
        key: String,

        /// Sign with private key (optional)
        #[arg(short = 's', long, value_name = "SIGNING_KEY")]
        sign: Option<String>,

        /// Symmetric cipher: aes256-gcm (default) or chacha20-poly1305
        #[arg(short = 'c', long, default_value = "aes256-gcm")]
        cipher: String,

        /// Security level (must match key)
        #[arg(short = 'l', long, default_value = "3")]
        security_level: u8,

        /// Delete original file after encryption
        #[arg(short = 'd', long)]
        delete: bool,
    },

    /// Decrypt a file
    Decrypt {
        /// Input encrypted file path
        #[arg(value_name = "INPUT")]
        input: String,

        /// Output file path (defaults to INPUT without .qcrypt)
        #[arg(value_name = "OUTPUT")]
        output: Option<String>,

        /// Private key file for decryption
        #[arg(short, long, value_name = "KEY_FILE")]
        key: String,

        /// Verify signature with public key (optional)
        #[arg(short = 'v', long, value_name = "VERIFY_KEY")]
        verify: Option<String>,

        /// Force overwrite existing output file
        #[arg(short = 'f', long)]
        force: bool,

        /// Delete encrypted file after decryption
        #[arg(short = 'd', long)]
        delete: bool,
    },
}
