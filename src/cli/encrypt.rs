use crate::cli::keygen::{load_kem_public_key_with_level, load_signing_keypair};
use crate::crypto::encrypt::{encrypt_file, CipherType};
use crate::crypto::SecurityLevel;
use crate::error::{QCryptError, Result};
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;
use std::io::Write;
use std::path::Path;

pub fn handle_encrypt(
    input: &str,
    output: Option<&str>,
    key: &str,
    sign: Option<&str>,
    cipher: &str,
    security_level: u8,
    delete: bool,
) -> Result<()> {
    println!("{}", style("Encrypting file with quantum-resistant cryptography...").cyan());

    // Validate input file exists
    if !Path::new(input).exists() {
        return Err(QCryptError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Input file not found: {}", input),
        )));
    }

    // Determine output path
    let output_path = output
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}.qcrypt", input));

    // Check if output exists
    if Path::new(&output_path).exists() {
        return Err(QCryptError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}", output_path),
        )));
    }

    // Parse security level
    let sec_level = match security_level {
        1 => SecurityLevel::Level1,
        3 => SecurityLevel::Level3,
        5 => SecurityLevel::Level5,
        _ => {
            return Err(QCryptError::UnsupportedAlgorithm(
                "Security level must be 1, 3, or 5".to_string(),
            ))
        }
    };

    // Parse cipher type
    let cipher_type = match cipher.to_lowercase().as_str() {
        "aes256-gcm" | "aes" => CipherType::Aes256Gcm,
        "chacha20-poly1305" | "chacha20" => CipherType::ChaCha20Poly1305,
        _ => {
            return Err(QCryptError::UnsupportedAlgorithm(format!(
                "Unknown cipher: {}. Use 'aes256-gcm' or 'chacha20-poly1305'",
                cipher
            )))
        }
    };

    // Load public key
    println!("  Loading recipient public key...");
    let (public_key, key_sec_level) = load_kem_public_key_with_level(key)?;

    // Use the security level from the key, ignoring command line parameter
    let sec_level = key_sec_level;

    // Load signing key if provided
    let signing_keypair = if let Some(sign_path) = sign {
        println!("  Loading signing key...");

        // Check if key is encrypted
        let key_content = fs::read_to_string(sign_path)?;
        let is_encrypted = key_content.contains("\"encrypted\": true");

        let password = if is_encrypted {
            print!("  Enter signing key password: ");
            std::io::stdout().flush().unwrap();
            let pw = rpassword::read_password()
                .map_err(|e| QCryptError::Crypto(format!("Failed to read password: {}", e)))?;
            Some(pw)
        } else {
            None
        };

        Some(load_signing_keypair(sign_path, password.as_deref())?)
    } else {
        None
    };

    // Get file size for progress
    let file_size = fs::metadata(input)?.len();
    println!(
        "  Input file: {} ({} bytes)",
        style(input).green(),
        file_size
    );
    println!("  Output file: {}", style(&output_path).green());
    println!(
        "  Cipher: {}",
        style(match cipher_type {
            CipherType::Aes256Gcm => "AES-256-GCM",
            CipherType::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        })
        .yellow()
    );
    if signing_keypair.is_some() {
        println!("  {}", style("✓ Digital signature enabled").green());
    }

    // Progress indicator
    let pb = ProgressBar::new(100);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  [{bar:40.cyan/blue}] {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );

    pb.set_message("Encrypting...");
    pb.set_position(20);

    // Perform encryption
    encrypt_file(
        input,
        &output_path,
        &public_key,
        sec_level,
        cipher_type,
        signing_keypair.as_ref(),
    )?;

    pb.set_position(100);
    pb.finish_with_message("Complete!");

    println!("\n{}", style("✓ File encrypted successfully!").green().bold());
    println!("  Output: {}", output_path);

    // Delete original if requested
    if delete {
        fs::remove_file(input)?;
        println!(
            "  {}",
            style("✓ Original file deleted").yellow()
        );
    }

    Ok(())
}
