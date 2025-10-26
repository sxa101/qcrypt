/// Encrypted file format handling
///
/// Format specification:
/// [Header: 64 bytes]
///   - Magic number (8 bytes): "QECRYPT1"
///   - Version (4 bytes)
///   - KEM Algorithm ID (4 bytes)
///   - Cipher Algorithm ID (4 bytes)
///   - Key encapsulation data length (4 bytes)
///   - Encrypted content length (8 bytes)
///   - Signature length (4 bytes)
///   - Nonce (12 bytes)
///   - Reserved (16 bytes)

use crate::error::{QCryptError, Result};
use std::io::{Read, Write};

pub const MAGIC_NUMBER: &[u8; 8] = b"QECRYPT1";
pub const VERSION: u32 = 1;
pub const HEADER_SIZE: usize = 64;

// Algorithm IDs
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmId {
    MlKem512 = 1,
    MlKem768 = 2,
    MlKem1024 = 3,
    MlDsa44 = 4,
    MlDsa65 = 5,
    MlDsa87 = 6,
    Aes256Gcm = 100,
    ChaCha20Poly1305 = 101,
}

impl AlgorithmId {
    pub fn from_u32(value: u32) -> Result<Self> {
        match value {
            1 => Ok(AlgorithmId::MlKem512),
            2 => Ok(AlgorithmId::MlKem768),
            3 => Ok(AlgorithmId::MlKem1024),
            4 => Ok(AlgorithmId::MlDsa44),
            5 => Ok(AlgorithmId::MlDsa65),
            6 => Ok(AlgorithmId::MlDsa87),
            100 => Ok(AlgorithmId::Aes256Gcm),
            101 => Ok(AlgorithmId::ChaCha20Poly1305),
            _ => Err(QCryptError::UnsupportedAlgorithm(format!(
                "Unknown algorithm ID: {}",
                value
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedFileHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub kem_algorithm_id: AlgorithmId,
    pub cipher_algorithm_id: AlgorithmId,
    pub kem_data_length: u32,
    pub encrypted_content_length: u64,
    pub signature_length: u32,
    pub nonce: [u8; 12],
}

impl EncryptedFileHeader {
    pub fn new(
        kem_algorithm_id: AlgorithmId,
        cipher_algorithm_id: AlgorithmId,
        kem_data_length: u32,
        encrypted_content_length: u64,
        signature_length: u32,
        nonce: [u8; 12],
    ) -> Self {
        Self {
            magic: *MAGIC_NUMBER,
            version: VERSION,
            kem_algorithm_id,
            cipher_algorithm_id,
            kem_data_length,
            encrypted_content_length,
            signature_length,
            nonce,
        }
    }

    /// Serialize header to bytes
    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];

        // Magic number (8 bytes)
        bytes[0..8].copy_from_slice(&self.magic);

        // Version (4 bytes)
        bytes[8..12].copy_from_slice(&self.version.to_le_bytes());

        // KEM Algorithm ID (4 bytes)
        bytes[12..16].copy_from_slice(&(self.kem_algorithm_id as u32).to_le_bytes());

        // Cipher Algorithm ID (4 bytes)
        bytes[16..20].copy_from_slice(&(self.cipher_algorithm_id as u32).to_le_bytes());

        // KEM data length (4 bytes)
        bytes[20..24].copy_from_slice(&self.kem_data_length.to_le_bytes());

        // Encrypted content length (8 bytes)
        bytes[24..32].copy_from_slice(&self.encrypted_content_length.to_le_bytes());

        // Signature length (4 bytes)
        bytes[32..36].copy_from_slice(&self.signature_length.to_le_bytes());

        // Nonce (12 bytes)
        bytes[36..48].copy_from_slice(&self.nonce);

        // Reserved (16 bytes) - already zeroed

        bytes
    }

    /// Deserialize header from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_SIZE {
            return Err(QCryptError::InvalidHeader(format!(
                "Header too short: expected {} bytes, got {}",
                HEADER_SIZE,
                bytes.len()
            )));
        }

        // Verify magic number
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if &magic != MAGIC_NUMBER {
            return Err(QCryptError::InvalidHeader(
                "Invalid magic number".to_string(),
            ));
        }

        // Parse version
        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if version != VERSION {
            return Err(QCryptError::InvalidHeader(format!(
                "Unsupported version: {}",
                version
            )));
        }

        // Parse KEM algorithm ID
        let kem_algorithm_id_raw = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let kem_algorithm_id = AlgorithmId::from_u32(kem_algorithm_id_raw)?;

        // Parse cipher algorithm ID
        let cipher_algorithm_id_raw = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
        let cipher_algorithm_id = AlgorithmId::from_u32(cipher_algorithm_id_raw)?;

        // Parse KEM data length
        let kem_data_length = u32::from_le_bytes(bytes[20..24].try_into().unwrap());

        // Parse encrypted content length
        let encrypted_content_length = u64::from_le_bytes(bytes[24..32].try_into().unwrap());

        // Parse signature length
        let signature_length = u32::from_le_bytes(bytes[32..36].try_into().unwrap());

        // Parse nonce
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[36..48]);

        Ok(Self {
            magic,
            version,
            kem_algorithm_id,
            cipher_algorithm_id,
            kem_data_length,
            encrypted_content_length,
            signature_length,
            nonce,
        })
    }

    /// Write header to a writer
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_all(&self.to_bytes())?;
        Ok(())
    }

    /// Read header from a reader
    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self> {
        let mut bytes = [0u8; HEADER_SIZE];
        reader.read_exact(&mut bytes)?;
        Self::from_bytes(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_serialization() {
        let nonce = [1u8; 12];
        let header = EncryptedFileHeader::new(
            AlgorithmId::MlKem768,
            1568,
            1024000,
            2420,
            nonce,
        );

        let bytes = header.to_bytes();
        let deserialized = EncryptedFileHeader::from_bytes(&bytes).unwrap();

        assert_eq!(deserialized.magic, *MAGIC_NUMBER);
        assert_eq!(deserialized.version, VERSION);
        assert_eq!(deserialized.algorithm_id, AlgorithmId::MlKem768);
        assert_eq!(deserialized.kem_data_length, 1568);
        assert_eq!(deserialized.encrypted_content_length, 1024000);
        assert_eq!(deserialized.signature_length, 2420);
        assert_eq!(deserialized.nonce, nonce);
    }

    #[test]
    fn test_invalid_magic() {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(b"INVALID!");

        let result = EncryptedFileHeader::from_bytes(&bytes);
        assert!(result.is_err());
    }
}
