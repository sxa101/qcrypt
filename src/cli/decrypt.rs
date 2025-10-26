use crate::cli::keygen::{load_kem_keypair, load_signing_public_key};
use crate::crypto::decrypt::decrypt_file;
use crate::error::{QCryptError, Result};
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use std::fs;
use std::io::Write;
use std::path::Path;

pub fn handle_decrypt(
    input: &str,
    output: Option<&str>,
    key: &str,
    verify: Option<&str>,
    force: bool,
    delete: bool,
) -> Result<()> {
    println!("{}", style("Decrypting file...").cyan());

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
        .unwrap_or_else(|| {
            if input.ends_with(".qcrypt") {
                input.trim_end_matches(".qcrypt").to_string()
            } else {
                format!("{}.decrypted", input)
            }
        });

    // Check if output exists (unless force is enabled)
    if !force && Path::new(&output_path).exists() {
        return Err(QCryptError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}. Use --force to overwrite", output_path),
        )));
    }

    // Check if key is encrypted
    let key_content = fs::read_to_string(key)?;
    let is_encrypted = key_content.contains("\"encrypted\": true");

    let password = if is_encrypted {
        print!("  Enter decryption key password: ");
        std::io::stdout().flush().unwrap();
        let pw = rpassword::read_password()
            .map_err(|e| QCryptError::Crypto(format!("Failed to read password: {}", e)))?;
        Some(pw)
    } else {
        None
    };

    // Load private key
    println!("  Loading private key...");
    let keypair = load_kem_keypair(key, password.as_deref())?;

    // Load verification key if provided
    let verify_key = if let Some(verify_path) = verify {
        println!("  Loading verification key...");
        Some(load_signing_public_key(verify_path)?)
    } else {
        None
    };

    // Get file size
    let file_size = fs::metadata(input)?.len();
    println!(
        "  Input file: {} ({} bytes)",
        style(input).green(),
        file_size
    );
    println!("  Output file: {}", style(&output_path).green());
    if verify_key.is_some() {
        println!("  {}", style("✓ Signature verification enabled").green());
    }

    // Progress indicator
    let pb = ProgressBar::new(100);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  [{bar:40.cyan/blue}] {msg}")
            .unwrap()
            .progress_chars("#>-"),
    );

    pb.set_message("Decrypting...");
    pb.set_position(20);

    // Perform decryption
    decrypt_file(
        input,
        &output_path,
        &keypair,
        verify_key.as_ref().map(|v| v.as_slice()),
    )?;

    pb.set_position(100);
    pb.finish_with_message("Complete!");

    println!("\n{}", style("✓ File decrypted successfully!").green().bold());
    println!("  Output: {}", output_path);

    if verify_key.is_some() {
        println!("  {}", style("✓ Signature verified").green().bold());
    }

    // Delete encrypted file if requested
    if delete {
        fs::remove_file(input)?;
        println!(
            "  {}",
            style("✓ Encrypted file deleted").yellow()
        );
    }

    Ok(())
}
