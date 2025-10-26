use super::{EncryptedFile, KemKeyPair, SecurityLevel, SigningKeyPair};
use crate::error::{QCryptError, Result};
use crate::format::{AlgorithmId, EncryptedFileHeader};
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng as AeadOsRng},
    Aes256Gcm, Nonce,
};
use ml_kem::{EncodedSizeUser, MlKem1024, MlKem512, MlKem768};
use ml_kem::kem::Encapsulate;
use crystals_dilithium::{dilithium2, dilithium3, dilithium5};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

/// Cipher type for symmetric encryption
#[derive(Debug, Clone, Copy)]
pub enum CipherType {
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherType {
    pub fn to_algorithm_id(&self) -> AlgorithmId {
        match self {
            CipherType::Aes256Gcm => AlgorithmId::Aes256Gcm,
            CipherType::ChaCha20Poly1305 => AlgorithmId::ChaCha20Poly1305,
        }
    }
}

/// Encrypt a file using hybrid post-quantum cryptography
pub fn encrypt_file<P: AsRef<Path>>(
    input_path: P,
    output_path: P,
    recipient_public_key: &[u8],
    security_level: SecurityLevel,
    cipher_type: CipherType,
    signing_key: Option<&SigningKeyPair>,
) -> Result<()> {
    // Read input file
    let plaintext = std::fs::read(&input_path)?;

    // Encrypt the data
    let encrypted = encrypt_data(
        &plaintext,
        recipient_public_key,
        security_level,
        cipher_type,
        signing_key,
    )?;

    // Write to output file
    let mut output_file = File::create(output_path)?;

    // Write header
    output_file.write_all(&encrypted.header_bytes)?;

    // Write KEM ciphertext
    output_file.write_all(&encrypted.kem_ciphertext)?;

    // Write encrypted content
    output_file.write_all(&encrypted.encrypted_content)?;

    // Write signature if present
    if let Some(signature) = &encrypted.signature {
        output_file.write_all(signature)?;
    }

    Ok(())
}

/// Encrypt data using hybrid post-quantum cryptography
pub fn encrypt_data(
    plaintext: &[u8],
    recipient_public_key: &[u8],
    security_level: SecurityLevel,
    cipher_type: CipherType,
    signing_key: Option<&SigningKeyPair>,
) -> Result<EncryptedFile> {
    // Generate random symmetric key
    let mut symmetric_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut symmetric_key);

    // Generate random nonce for AEAD
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    // Encrypt the plaintext with the symmetric key
    let encrypted_content = match cipher_type {
        CipherType::Aes256Gcm => {
            let cipher = Aes256Gcm::new(&symmetric_key.into());
            let nonce = Nonce::from_slice(&nonce_bytes);

            cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| QCryptError::Encryption(format!("AES-GCM encryption failed: {}", e)))?
        }
        CipherType::ChaCha20Poly1305 => {
            use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce as ChachaNonce};

            let cipher = ChaCha20Poly1305::new(Key::from_slice(&symmetric_key));
            let nonce = ChachaNonce::from_slice(&nonce_bytes);

            cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| {
                    QCryptError::Encryption(format!("ChaCha20-Poly1305 encryption failed: {}", e))
                })?
        }
    };

    // Encapsulate the symmetric key using ML-KEM
    let (kem_ciphertext, kem_algorithm_id) =
        encapsulate_key(&symmetric_key, recipient_public_key, security_level)?;

    // Sign the encrypted data if signing key provided
    let signature = if let Some(signer) = signing_key {
        // Create hash of header + KEM ciphertext + encrypted content for signing
        let mut hasher = Sha256::new();
        hasher.update(&kem_ciphertext);
        hasher.update(&encrypted_content);
        let message_hash = hasher.finalize();

        Some(sign_data(&message_hash, signer)?)
    } else {
        None
    };

    let signature_length = signature.as_ref().map(|s| s.len()).unwrap_or(0) as u32;

    // Create header
    let header = EncryptedFileHeader::new(
        kem_algorithm_id,
        cipher_type.to_algorithm_id(),
        kem_ciphertext.len() as u32,
        encrypted_content.len() as u64,
        signature_length,
        nonce_bytes,
    );

    Ok(EncryptedFile {
        header_bytes: header.to_bytes().to_vec(),
        kem_ciphertext,
        encrypted_content,
        signature,
    })
}

/// Encapsulate a symmetric key using ML-KEM
fn encapsulate_key(
    symmetric_key: &[u8; 32],
    public_key: &[u8],
    security_level: SecurityLevel,
) -> Result<(Vec<u8>, AlgorithmId)> {
    use rand::rngs::OsRng;

    match security_level {
        SecurityLevel::Level1 => {
            // ML-KEM-512
            type EK = <MlKem512 as ml_kem::KemCore>::EncapsulationKey;
            let ek_bytes: &ml_kem::Encoded<EK> = public_key.try_into()
                .map_err(|_| QCryptError::InvalidKeyFormat("Invalid ML-KEM-512 public key length".to_string()))?;
            let ek = EK::from_bytes(ek_bytes);

            let (ct, ss) = ek.encapsulate(&mut OsRng)
                .map_err(|e| QCryptError::Encryption(format!("ML-KEM-512 encapsulation failed: {:?}", e)))?;

            // XOR symmetric key with shared secret
            let mut protected_key = *symmetric_key;
            for (i, byte) in ss.iter().take(32).enumerate() {
                protected_key[i] ^= byte;
            }

            // Append protected key to ciphertext
            let mut result = ct.to_vec();
            result.extend_from_slice(&protected_key);

            Ok((result, AlgorithmId::MlKem512))
        }
        SecurityLevel::Level3 => {
            // ML-KEM-768
            type EK = <MlKem768 as ml_kem::KemCore>::EncapsulationKey;
            let ek_bytes: &ml_kem::Encoded<EK> = public_key.try_into()
                .map_err(|_| QCryptError::InvalidKeyFormat("Invalid ML-KEM-768 public key length".to_string()))?;
            let ek = EK::from_bytes(ek_bytes);

            let (ct, ss) = ek.encapsulate(&mut OsRng)
                .map_err(|e| QCryptError::Encryption(format!("ML-KEM-768 encapsulation failed: {:?}", e)))?;

            let mut protected_key = *symmetric_key;
            for (i, byte) in ss.iter().take(32).enumerate() {
                protected_key[i] ^= byte;
            }

            let mut result = ct.to_vec();
            result.extend_from_slice(&protected_key);

            Ok((result, AlgorithmId::MlKem768))
        }
        SecurityLevel::Level5 => {
            // ML-KEM-1024
            type EK = <MlKem1024 as ml_kem::KemCore>::EncapsulationKey;
            let ek_bytes: &ml_kem::Encoded<EK> = public_key.try_into()
                .map_err(|_| QCryptError::InvalidKeyFormat("Invalid ML-KEM-1024 public key length".to_string()))?;
            let ek = EK::from_bytes(ek_bytes);

            let (ct, ss) = ek.encapsulate(&mut OsRng)
                .map_err(|e| QCryptError::Encryption(format!("ML-KEM-1024 encapsulation failed: {:?}", e)))?;

            let mut protected_key = *symmetric_key;
            for (i, byte) in ss.iter().take(32).enumerate() {
                protected_key[i] ^= byte;
            }

            let mut result = ct.to_vec();
            result.extend_from_slice(&protected_key);

            Ok((result, AlgorithmId::MlKem1024))
        }
    }
}

/// Sign data using Dilithium
fn sign_data(message: &[u8], signing_keypair: &SigningKeyPair) -> Result<Vec<u8>> {
    match signing_keypair.security_level {
        SecurityLevel::Level1 => {
            let sk = dilithium2::SecretKey::from_bytes(&signing_keypair.secret_key);
            let signature = sk.sign(message);
            Ok(signature.to_vec())
        }
        SecurityLevel::Level3 => {
            let sk = dilithium3::SecretKey::from_bytes(&signing_keypair.secret_key);
            let signature = sk.sign(message);
            Ok(signature.to_vec())
        }
        SecurityLevel::Level5 => {
            let sk = dilithium5::SecretKey::from_bytes(&signing_keypair.secret_key);
            let signature = sk.sign(message);
            Ok(signature.to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keygen::generate_kem_keypair;

    #[test]
    fn test_data_encryption() {
        let plaintext = b"Hello, quantum world!";
        let keypair = generate_kem_keypair(SecurityLevel::Level3).unwrap();

        let encrypted = encrypt_data(
            plaintext,
            &keypair.public_key,
            SecurityLevel::Level3,
            CipherType::Aes256Gcm,
            None,
        )
        .unwrap();

        assert!(!encrypted.kem_ciphertext.is_empty());
        assert!(!encrypted.encrypted_content.is_empty());
        assert_ne!(&encrypted.encrypted_content[..], plaintext);
    }
}
