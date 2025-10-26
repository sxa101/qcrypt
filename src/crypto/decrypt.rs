use super::{KemKeyPair, SecurityLevel};
use crate::error::{QCryptError, Result};
use crate::format::{AlgorithmId, EncryptedFileHeader, HEADER_SIZE};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use ml_kem::{EncodedSizeUser, MlKem1024, MlKem512, MlKem768};
use ml_kem::kem::Decapsulate;
use crystals_dilithium::{dilithium2, dilithium3, dilithium5};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Decrypt a file encrypted with qcrypt
pub fn decrypt_file<P: AsRef<Path>>(
    input_path: P,
    output_path: P,
    recipient_keypair: &KemKeyPair,
    verifying_public_key: Option<&[u8]>,
) -> Result<()> {
    // Read encrypted file
    let encrypted_data = std::fs::read(&input_path)?;

    // Decrypt the data
    let plaintext = decrypt_data(&encrypted_data, recipient_keypair, verifying_public_key)?;

    // Write to output file
    std::fs::write(output_path, plaintext)?;

    Ok(())
}

/// Decrypt data encrypted with qcrypt
pub fn decrypt_data(
    encrypted_data: &[u8],
    recipient_keypair: &KemKeyPair,
    verifying_public_key: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if encrypted_data.len() < HEADER_SIZE {
        return Err(QCryptError::InvalidFileFormat(
            "File too short to contain header".to_string(),
        ));
    }

    // Parse header
    let header = EncryptedFileHeader::from_bytes(&encrypted_data[..HEADER_SIZE])?;

    let mut offset = HEADER_SIZE;

    // Extract KEM ciphertext
    let kem_end = offset + header.kem_data_length as usize;
    if kem_end > encrypted_data.len() {
        return Err(QCryptError::InvalidFileFormat(
            "KEM ciphertext extends beyond file".to_string(),
        ));
    }
    let kem_ciphertext = &encrypted_data[offset..kem_end];
    offset = kem_end;

    // Extract encrypted content
    let content_end = offset + header.encrypted_content_length as usize;
    if content_end > encrypted_data.len() {
        return Err(QCryptError::InvalidFileFormat(
            "Encrypted content extends beyond file".to_string(),
        ));
    }
    let encrypted_content = &encrypted_data[offset..content_end];
    offset = content_end;

    // Extract signature if present
    let signature = if header.signature_length > 0 {
        let sig_end = offset + header.signature_length as usize;
        if sig_end > encrypted_data.len() {
            return Err(QCryptError::InvalidFileFormat(
                "Signature extends beyond file".to_string(),
            ));
        }
        Some(&encrypted_data[offset..sig_end])
    } else {
        None
    };

    // Verify signature if present
    if let Some(sig) = signature {
        if let Some(verify_key) = verifying_public_key {
            // Create hash of KEM ciphertext + encrypted content
            let mut hasher = Sha256::new();
            hasher.update(kem_ciphertext);
            hasher.update(encrypted_content);
            let message_hash = hasher.finalize();

            verify_signature(&message_hash, sig, verify_key, recipient_keypair.security_level)?;
        } else {
            return Err(QCryptError::SignatureVerification(
                "Signature present but no verification key provided".to_string(),
            ));
        }
    }

    // Decapsulate symmetric key
    let symmetric_key = decapsulate_key(kem_ciphertext, recipient_keypair, &header.kem_algorithm_id)?;

    // Decrypt content
    let plaintext = match header.cipher_algorithm_id {
        AlgorithmId::Aes256Gcm => {
            let cipher = Aes256Gcm::new(&symmetric_key.into());
            let nonce = Nonce::from_slice(&header.nonce);

            cipher
                .decrypt(nonce, encrypted_content)
                .map_err(|e| QCryptError::Decryption(format!("AES-GCM decryption failed: {}", e)))?
        }
        AlgorithmId::ChaCha20Poly1305 => {
            use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce as ChachaNonce};

            let cipher = ChaCha20Poly1305::new(Key::from_slice(&symmetric_key));
            let nonce = ChachaNonce::from_slice(&header.nonce);

            cipher
                .decrypt(nonce, encrypted_content)
                .map_err(|e| {
                    QCryptError::Decryption(format!("ChaCha20-Poly1305 decryption failed: {}", e))
                })?
        }
        _ => {
            return Err(QCryptError::UnsupportedAlgorithm(format!(
                "Cipher algorithm {:?} not supported for decryption",
                header.cipher_algorithm_id
            )))
        }
    };

    Ok(plaintext)
}

/// Decapsulate symmetric key using ML-KEM
fn decapsulate_key(
    kem_data: &[u8],
    keypair: &KemKeyPair,
    algorithm_id: &AlgorithmId,
) -> Result<[u8; 32]> {
    // ML-KEM ciphertext sizes from NIST spec
    let (ct_size, expected_dk_size): (usize, usize) = match algorithm_id {
        AlgorithmId::MlKem512 => (768, 1632),   // ct=768, dk=1632
        AlgorithmId::MlKem768 => (1088, 2400),  // ct=1088, dk=2400
        AlgorithmId::MlKem1024 => (1568, 3168), // ct=1568, dk=3168
        _ => {
            return Err(QCryptError::UnsupportedAlgorithm(format!(
                "KEM algorithm {:?} not supported",
                algorithm_id
            )))
        }
    };

    if kem_data.len() < ct_size + 32 {
        return Err(QCryptError::InvalidFileFormat(
            format!("KEM data too short: expected at least {}, got {}", ct_size + 32, kem_data.len()),
        ));
    }

    if keypair.secret_key.len() != expected_dk_size {
        return Err(QCryptError::InvalidKeyFormat(
            format!("Invalid secret key length: expected {}, got {}", expected_dk_size, keypair.secret_key.len()),
        ));
    }

    let protected_key = &kem_data[ct_size..ct_size + 32];

    match algorithm_id {
        AlgorithmId::MlKem512 => {
            type DK = <MlKem512 as ml_kem::KemCore>::DecapsulationKey;
            let dk_bytes: &ml_kem::Encoded<DK> = keypair.secret_key.as_slice().try_into().map_err(|_| {
                QCryptError::InvalidKeyFormat("Invalid ML-KEM-512 secret key".to_string())
            })?;
            let dk = DK::from_bytes(dk_bytes);

            let ct_bytes: &[u8; 768] = kem_data[..ct_size].try_into()
                .map_err(|_| QCryptError::InvalidFileFormat("Invalid ciphertext size".to_string()))?;
            let ct_array = ml_kem::array::Array::from_slice(ct_bytes);

            let ss = dk
                .decapsulate(ct_array)
                .map_err(|e| QCryptError::Decryption(format!("ML-KEM-512 decapsulation failed: {:?}", e)))?;

            let mut symmetric_key = [0u8; 32];
            for (i, byte) in ss.iter().take(32).enumerate() {
                symmetric_key[i] = protected_key[i] ^ byte;
            }
            Ok(symmetric_key)
        }
        AlgorithmId::MlKem768 => {
            type DK = <MlKem768 as ml_kem::KemCore>::DecapsulationKey;
            let dk_bytes: &ml_kem::Encoded<DK> = keypair.secret_key.as_slice().try_into().map_err(|_| {
                QCryptError::InvalidKeyFormat("Invalid ML-KEM-768 secret key".to_string())
            })?;
            let dk = DK::from_bytes(dk_bytes);

            let ct_bytes: &[u8; 1088] = kem_data[..ct_size].try_into()
                .map_err(|_| QCryptError::InvalidFileFormat("Invalid ciphertext size".to_string()))?;
            let ct_array = ml_kem::array::Array::from_slice(ct_bytes);

            let ss = dk
                .decapsulate(ct_array)
                .map_err(|e| QCryptError::Decryption(format!("ML-KEM-768 decapsulation failed: {:?}", e)))?;

            let mut symmetric_key = [0u8; 32];
            for (i, byte) in ss.iter().take(32).enumerate() {
                symmetric_key[i] = protected_key[i] ^ byte;
            }
            Ok(symmetric_key)
        }
        AlgorithmId::MlKem1024 => {
            type DK = <MlKem1024 as ml_kem::KemCore>::DecapsulationKey;
            let dk_bytes: &ml_kem::Encoded<DK> = keypair.secret_key.as_slice().try_into().map_err(|_| {
                QCryptError::InvalidKeyFormat("Invalid ML-KEM-1024 secret key".to_string())
            })?;
            let dk = DK::from_bytes(dk_bytes);

            let ct_bytes: &[u8; 1568] = kem_data[..ct_size].try_into()
                .map_err(|_| QCryptError::InvalidFileFormat("Invalid ciphertext size".to_string()))?;
            let ct_array = ml_kem::array::Array::from_slice(ct_bytes);

            let ss = dk
                .decapsulate(ct_array)
                .map_err(|e| QCryptError::Decryption(format!("ML-KEM-1024 decapsulation failed: {:?}", e)))?;

            let mut symmetric_key = [0u8; 32];
            for (i, byte) in ss.iter().take(32).enumerate() {
                symmetric_key[i] = protected_key[i] ^ byte;
            }
            Ok(symmetric_key)
        }
        _ => unreachable!(),
    }
}

/// Verify signature using Dilithium
fn verify_signature(
    message: &[u8],
    signature: &[u8],
    public_key: &[u8],
    security_level: SecurityLevel,
) -> Result<()> {
    let verified = match security_level {
        SecurityLevel::Level1 => {
            let pk = dilithium2::PublicKey::from_bytes(public_key);
            pk.verify(message, signature)
        }
        SecurityLevel::Level3 => {
            let pk = dilithium3::PublicKey::from_bytes(public_key);
            pk.verify(message, signature)
        }
        SecurityLevel::Level5 => {
            let pk = dilithium5::PublicKey::from_bytes(public_key);
            pk.verify(message, signature)
        }
    };

    if verified {
        Ok(())
    } else {
        Err(QCryptError::SignatureVerification(
            "Signature verification failed".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encrypt::{encrypt_data, CipherType};
    use crate::crypto::keygen::generate_kem_keypair;

    #[test]
    fn test_encryption_decryption_roundtrip() {
        let plaintext = b"This is a test message for quantum-resistant encryption!";
        let keypair = generate_kem_keypair(SecurityLevel::Level3).unwrap();

        // Encrypt
        let encrypted = encrypt_data(
            plaintext,
            &keypair.public_key,
            SecurityLevel::Level3,
            CipherType::Aes256Gcm,
            None,
        )
        .unwrap();

        // Combine into single buffer
        let mut encrypted_data = Vec::new();
        encrypted_data.extend_from_slice(&encrypted.header_bytes);
        encrypted_data.extend_from_slice(&encrypted.kem_ciphertext);
        encrypted_data.extend_from_slice(&encrypted.encrypted_content);

        // Decrypt
        let decrypted = decrypt_data(&encrypted_data, &keypair, None).unwrap();

        assert_eq!(plaintext, &decrypted[..]);
    }
}
