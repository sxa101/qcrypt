use crate::crypto::keygen::{encrypt_private_key, generate_kem_keypair, generate_signing_keypair};
use crate::crypto::{KemKeyPair, SecurityLevel, SigningKeyPair};
use crate::error::{QCryptError, Result};
use console::style;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;

#[derive(Serialize, Deserialize)]
struct KeyFile {
    key_type: String,
    security_level: String,
    public_key: String,
    private_key: String,
    encrypted: bool,
}

pub fn handle_keygen(
    key_type: &str,
    security_level: u8,
    output: &str,
    password: bool,
    format: &str,
) -> Result<()> {
    println!("{}", style("Generating quantum-resistant key pair...").cyan());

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

    let password_str = if password {
        println!("{}", style("Password protection enabled").yellow());
        print!("Enter password: ");
        std::io::stdout().flush().unwrap();
        let pw = rpassword::read_password()
            .map_err(|e| QCryptError::Crypto(format!("Failed to read password: {}", e)))?;
        print!("Confirm password: ");
        std::io::stdout().flush().unwrap();
        let pw_confirm = rpassword::read_password()
            .map_err(|e| QCryptError::Crypto(format!("Failed to read password: {}", e)))?;

        if pw != pw_confirm {
            return Err(QCryptError::InvalidPassword);
        }
        Some(pw)
    } else {
        None
    };

    match key_type.to_lowercase().as_str() {
        "kem" => {
            let keypair = generate_kem_keypair(sec_level)?;
            save_kem_keypair(&keypair, output, password_str.as_deref(), format)?;

            println!(
                "{}",
                style("✓ KEM key pair generated successfully!").green().bold()
            );
            println!("  Public key:  {}.pub.json", output);
            println!("  Private key: {}.key.json", output);

            if password {
                println!(
                    "  {}",
                    style("Private key is encrypted with password").yellow()
                );
            }
        }
        "signing" | "sign" => {
            let keypair = generate_signing_keypair(sec_level)?;
            save_signing_keypair(&keypair, output, password_str.as_deref(), format)?;

            println!(
                "{}",
                style("✓ Signing key pair generated successfully!").green().bold()
            );
            println!("  Public key:  {}.pub.json", output);
            println!("  Private key: {}.key.json", output);

            if password {
                println!(
                    "  {}",
                    style("Private key is encrypted with password").yellow()
                );
            }
        }
        _ => {
            return Err(QCryptError::UnsupportedAlgorithm(format!(
                "Unknown key type: {}. Use 'kem' or 'signing'",
                key_type
            )))
        }
    }

    println!(
        "\n{}",
        style("Security Level: ").bold().to_string()
            + &match sec_level {
                SecurityLevel::Level1 => "Level 1 (equivalent to AES-128)",
                SecurityLevel::Level3 => "Level 3 (equivalent to AES-192)",
                SecurityLevel::Level5 => "Level 5 (equivalent to AES-256)",
            }
    );

    Ok(())
}

fn save_kem_keypair(
    keypair: &KemKeyPair,
    output: &str,
    password: Option<&str>,
    format: &str,
) -> Result<()> {
    let security_level_str = match keypair.security_level {
        SecurityLevel::Level1 => "Level1",
        SecurityLevel::Level3 => "Level3",
        SecurityLevel::Level5 => "Level5",
    };

    // Save public key
    let public_key_file = KeyFile {
        key_type: "kem".to_string(),
        security_level: security_level_str.to_string(),
        public_key: base64::encode(&keypair.public_key),
        private_key: String::new(),
        encrypted: false,
    };

    let pub_path = format!("{}.pub.json", output);
    fs::write(&pub_path, serde_json::to_string_pretty(&public_key_file)?)?;

    // Set permissions to 644 on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;
    }

    // Save private key
    let private_key_data = if let Some(pw) = password {
        encrypt_private_key(&keypair.secret_key, pw)?
    } else {
        keypair.secret_key.clone()
    };

    let private_key_file = KeyFile {
        key_type: "kem".to_string(),
        security_level: security_level_str.to_string(),
        public_key: String::new(),
        private_key: base64::encode(&private_key_data),
        encrypted: password.is_some(),
    };

    let priv_path = format!("{}.key.json", output);
    fs::write(&priv_path, serde_json::to_string_pretty(&private_key_file)?)?;

    // Set permissions to 600 on Unix (owner read/write only)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

fn save_signing_keypair(
    keypair: &SigningKeyPair,
    output: &str,
    password: Option<&str>,
    format: &str,
) -> Result<()> {
    let security_level_str = match keypair.security_level {
        SecurityLevel::Level1 => "Level1",
        SecurityLevel::Level3 => "Level3",
        SecurityLevel::Level5 => "Level5",
    };

    // Save public key
    let public_key_file = KeyFile {
        key_type: "signing".to_string(),
        security_level: security_level_str.to_string(),
        public_key: base64::encode(&keypair.public_key),
        private_key: String::new(),
        encrypted: false,
    };

    let pub_path = format!("{}.pub.json", output);
    fs::write(&pub_path, serde_json::to_string_pretty(&public_key_file)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o644))?;
    }

    // Save private key
    let private_key_data = if let Some(pw) = password {
        encrypt_private_key(&keypair.secret_key, pw)?
    } else {
        keypair.secret_key.clone()
    };

    let private_key_file = KeyFile {
        key_type: "signing".to_string(),
        security_level: security_level_str.to_string(),
        public_key: String::new(),
        private_key: base64::encode(&private_key_data),
        encrypted: password.is_some(),
    };

    let priv_path = format!("{}.key.json", output);
    fs::write(&priv_path, serde_json::to_string_pretty(&private_key_file)?)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

pub fn load_kem_public_key(path: &str) -> Result<Vec<u8>> {
    let content = fs::read_to_string(path)?;
    let key_file: KeyFile = serde_json::from_str(&content)?;

    if key_file.key_type != "kem" {
        return Err(QCryptError::InvalidKeyFormat(format!(
            "Expected KEM key, got {}",
            key_file.key_type
        )));
    }

    Ok(base64::decode(&key_file.public_key)?)
}

pub fn load_kem_public_key_with_level(path: &str) -> Result<(Vec<u8>, SecurityLevel)> {
    let content = fs::read_to_string(path)?;
    let key_file: KeyFile = serde_json::from_str(&content)?;

    if key_file.key_type != "kem" {
        return Err(QCryptError::InvalidKeyFormat(format!(
            "Expected KEM key, got {}",
            key_file.key_type
        )));
    }

    let security_level = match key_file.security_level.as_str() {
        "Level1" => SecurityLevel::Level1,
        "Level3" => SecurityLevel::Level3,
        "Level5" => SecurityLevel::Level5,
        _ => {
            return Err(QCryptError::InvalidKeyFormat(format!(
                "Unknown security level: {}",
                key_file.security_level
            )))
        }
    };

    Ok((base64::decode(&key_file.public_key)?, security_level))
}

pub fn load_kem_keypair(path: &str, password: Option<&str>) -> Result<KemKeyPair> {
    let content = fs::read_to_string(path)?;
    let key_file: KeyFile = serde_json::from_str(&content)?;

    if key_file.key_type != "kem" {
        return Err(QCryptError::InvalidKeyFormat(format!(
            "Expected KEM key, got {}",
            key_file.key_type
        )));
    }

    let private_key_data = base64::decode(&key_file.private_key)
?;

    let secret_key = if key_file.encrypted {
        if let Some(pw) = password {
            crate::crypto::keygen::decrypt_private_key(&private_key_data, pw)?
        } else {
            return Err(QCryptError::PasswordRequired);
        }
    } else {
        private_key_data
    };

    let security_level = match key_file.security_level.as_str() {
        "Level1" => SecurityLevel::Level1,
        "Level3" => SecurityLevel::Level3,
        "Level5" => SecurityLevel::Level5,
        _ => {
            return Err(QCryptError::InvalidKeyFormat(format!(
                "Unknown security level: {}",
                key_file.security_level
            )))
        }
    };

    // We don't have the public key in private key file, so load it from .pub file
    let pub_path = path.replace(".key.json", ".pub.json");
    let public_key = load_kem_public_key(&pub_path)?;

    Ok(KemKeyPair {
        public_key,
        secret_key,
        security_level,
    })
}

pub fn load_signing_keypair(path: &str, password: Option<&str>) -> Result<SigningKeyPair> {
    let content = fs::read_to_string(path)?;
    let key_file: KeyFile = serde_json::from_str(&content)?;

    if key_file.key_type != "signing" {
        return Err(QCryptError::InvalidKeyFormat(format!(
            "Expected signing key, got {}",
            key_file.key_type
        )));
    }

    let private_key_data = base64::decode(&key_file.private_key)
?;

    let secret_key = if key_file.encrypted {
        if let Some(pw) = password {
            crate::crypto::keygen::decrypt_private_key(&private_key_data, pw)?
        } else {
            return Err(QCryptError::PasswordRequired);
        }
    } else {
        private_key_data
    };

    let security_level = match key_file.security_level.as_str() {
        "Level1" => SecurityLevel::Level1,
        "Level3" => SecurityLevel::Level3,
        "Level5" => SecurityLevel::Level5,
        _ => {
            return Err(QCryptError::InvalidKeyFormat(format!(
                "Unknown security level: {}",
                key_file.security_level
            )))
        }
    };

    let pub_path = path.replace(".key.json", ".pub.json");
    let public_key = {
        let content = fs::read_to_string(&pub_path)?;
        let key_file: KeyFile = serde_json::from_str(&content)?;
        base64::decode(&key_file.public_key)
            .map_err(|e| QCryptError::InvalidKeyFormat(format!("Base64 decode error: {}", e)))?
    };

    Ok(SigningKeyPair {
        public_key,
        secret_key,
        security_level,
    })
}

pub fn load_signing_public_key(path: &str) -> Result<Vec<u8>> {
    let content = fs::read_to_string(path)?;
    let key_file: KeyFile = serde_json::from_str(&content)?;

    if key_file.key_type != "signing" {
        return Err(QCryptError::InvalidKeyFormat(format!(
            "Expected signing key, got {}",
            key_file.key_type
        )));
    }

    base64::decode(&key_file.public_key)
        .map_err(|e| QCryptError::InvalidKeyFormat(format!("Base64 decode error: {}", e)))
}
