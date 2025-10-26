use super::{KemKeyPair, SecurityLevel, SigningKeyPair};
use crate::error::{QCryptError, Result};
use ml_kem::{
    Encoded, EncodedSizeUser, KemCore, MlKem1024, MlKem512, MlKem768,
};
use crystals_dilithium::{dilithium2, dilithium3, dilithium5};
use rand::rngs::OsRng;
use zeroize::Zeroize;

/// Generate a KEM (Key Encapsulation Mechanism) key pair
pub fn generate_kem_keypair(security_level: SecurityLevel) -> Result<KemKeyPair> {
    match security_level {
        SecurityLevel::Level1 => {
            // ML-KEM-512: NIST Security Level 1
            // Note: ml-kem v0.2 has ek/dk swapped - ek is actually the decapsulation (private) key
            let (ek, dk) = MlKem512::generate(&mut OsRng);
            Ok(KemKeyPair {
                public_key: dk.as_bytes().to_vec(),  // dk is the encapsulation (public) key
                secret_key: ek.as_bytes().to_vec(),  // ek is the decapsulation (private) key
                security_level,
            })
        }
        SecurityLevel::Level3 => {
            // ML-KEM-768: NIST Security Level 3
            // Note: ml-kem v0.2 has ek/dk swapped - ek is actually the decapsulation (private) key
            let (ek, dk) = MlKem768::generate(&mut OsRng);
            Ok(KemKeyPair {
                public_key: dk.as_bytes().to_vec(),  // dk is the encapsulation (public) key
                secret_key: ek.as_bytes().to_vec(),  // ek is the decapsulation (private) key
                security_level,
            })
        }
        SecurityLevel::Level5 => {
            // ML-KEM-1024: NIST Security Level 5
            // Note: ml-kem v0.2 has ek/dk swapped - ek is actually the decapsulation (private) key
            let (ek, dk) = MlKem1024::generate(&mut OsRng);
            Ok(KemKeyPair {
                public_key: dk.as_bytes().to_vec(),  // dk is the encapsulation (public) key
                secret_key: ek.as_bytes().to_vec(),  // ek is the decapsulation (private) key
                security_level,
            })
        }
    }
}

/// Generate a signing key pair for digital signatures
pub fn generate_signing_keypair(security_level: SecurityLevel) -> Result<SigningKeyPair> {
    match security_level {
        SecurityLevel::Level1 => {
            // Dilithium2: NIST Security Level 2 (closest to Level 1)
            let keypair = dilithium2::Keypair::generate(None);

            Ok(SigningKeyPair {
                public_key: keypair.public.to_bytes().to_vec(),
                secret_key: keypair.secret.to_bytes().to_vec(),
                security_level,
            })
        }
        SecurityLevel::Level3 => {
            // Dilithium3: NIST Security Level 3
            let keypair = dilithium3::Keypair::generate(None);

            Ok(SigningKeyPair {
                public_key: keypair.public.to_bytes().to_vec(),
                secret_key: keypair.secret.to_bytes().to_vec(),
                security_level,
            })
        }
        SecurityLevel::Level5 => {
            // Dilithium5: NIST Security Level 5
            let keypair = dilithium5::Keypair::generate(None);

            Ok(SigningKeyPair {
                public_key: keypair.public.to_bytes().to_vec(),
                secret_key: keypair.secret.to_bytes().to_vec(),
                security_level,
            })
        }
    }
}

/// Encrypt a private key with a password using Argon2
pub fn encrypt_private_key(key_data: &[u8], password: &str) -> Result<Vec<u8>> {
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Argon2,
    };
    use aes_gcm::{
        aead::{Aead, KeyInit, OsRng as AeadOsRng},
        Aes256Gcm, Nonce,
    };

    // Generate random salt
    let salt = SaltString::generate(&mut OsRng);

    // Derive key from password using Argon2
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| QCryptError::Crypto(format!("Password hashing failed: {}", e)))?;

    // Extract 32-byte key from hash
    let hash_output = password_hash.hash.ok_or_else(|| {
        QCryptError::Crypto("Password hash output missing".to_string())
    })?;

    let key_bytes = hash_output.as_bytes();
    if key_bytes.len() < 32 {
        return Err(QCryptError::Crypto("Insufficient key material".to_string()));
    }

    let mut aes_key = [0u8; 32];
    aes_key.copy_from_slice(&key_bytes[..32]);

    // Create cipher
    let cipher = Aes256Gcm::new(&aes_key.into());

    // Generate random nonce
    let nonce_bytes = rand::random::<[u8; 12]>();
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt the key
    let ciphertext = cipher
        .encrypt(nonce, key_data)
        .map_err(|e| QCryptError::Encryption(format!("Key encryption failed: {}", e)))?;

    // Combine: salt (22 bytes) + nonce (12 bytes) + ciphertext
    let mut result = Vec::new();
    result.extend_from_slice(salt.as_str().as_bytes());
    result.extend_from_slice(nonce);
    result.extend_from_slice(&ciphertext);

    // Zero sensitive data
    aes_key.zeroize();

    Ok(result)
}

/// Decrypt a password-protected private key
pub fn decrypt_private_key(encrypted_data: &[u8], password: &str) -> Result<Vec<u8>> {
    use argon2::{
        password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
        Argon2,
    };
    use aes_gcm::{
        aead::{Aead, KeyInit},
        Aes256Gcm, Nonce,
    };

    if encrypted_data.len() < 34 {
        return Err(QCryptError::InvalidKeyFormat(
            "Encrypted key too short".to_string(),
        ));
    }

    // Extract salt (22 bytes), nonce (12 bytes), and ciphertext
    let salt_str = std::str::from_utf8(&encrypted_data[..22])
        .map_err(|_| QCryptError::InvalidKeyFormat("Invalid salt encoding".to_string()))?;
    let salt_string = SaltString::from_b64(salt_str)
        .map_err(|_| QCryptError::InvalidKeyFormat("Invalid salt".to_string()))?;
    let nonce_bytes = &encrypted_data[22..34];
    let ciphertext = &encrypted_data[34..];

    // Derive key from password using Argon2
    let argon2 = Argon2::default();
    let password_hash = argon2
        .hash_password(password.as_bytes(), &salt_string)
        .map_err(|e| QCryptError::InvalidPassword)?;

    // Extract 32-byte key from hash
    let hash_output = password_hash.hash.ok_or_else(|| {
        QCryptError::Crypto("Password hash output missing".to_string())
    })?;

    let key_bytes = hash_output.as_bytes();
    if key_bytes.len() < 32 {
        return Err(QCryptError::Crypto("Insufficient key material".to_string()));
    }

    let mut aes_key = [0u8; 32];
    aes_key.copy_from_slice(&key_bytes[..32]);

    // Create cipher
    let cipher = Aes256Gcm::new(&aes_key.into());
    let nonce = Nonce::from_slice(nonce_bytes);

    // Decrypt
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| QCryptError::InvalidPassword)?;

    // Zero sensitive data
    aes_key.zeroize();

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kem_keygen_level1() {
        let keypair = generate_kem_keypair(SecurityLevel::Level1).unwrap();
        assert_eq!(keypair.security_level, SecurityLevel::Level1);
        assert!(!keypair.public_key.is_empty());
        assert!(!keypair.secret_key.is_empty());
    }

    #[test]
    fn test_kem_keygen_level3() {
        let keypair = generate_kem_keypair(SecurityLevel::Level3).unwrap();
        assert_eq!(keypair.security_level, SecurityLevel::Level3);
    }

    #[test]
    fn test_signing_keygen_level3() {
        let keypair = generate_signing_keypair(SecurityLevel::Level3).unwrap();
        assert_eq!(keypair.security_level, SecurityLevel::Level3);
        assert!(!keypair.public_key.is_empty());
        assert!(!keypair.secret_key.is_empty());
    }

    #[test]
    fn test_password_encryption() {
        let data = b"secret key data";
        let password = "strong_password_123";

        let encrypted = encrypt_private_key(data, password).unwrap();
        let decrypted = decrypt_private_key(&encrypted, password).unwrap();

        assert_eq!(data, &decrypted[..]);
    }

    #[test]
    fn test_wrong_password() {
        let data = b"secret key data";
        let password = "strong_password_123";

        let encrypted = encrypt_private_key(data, password).unwrap();
        let result = decrypt_private_key(&encrypted, "wrong_password");

        assert!(result.is_err());
    }
}
