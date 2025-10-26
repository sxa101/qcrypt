pub mod keygen;
pub mod encrypt;
pub mod decrypt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Security levels for quantum resistance
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityLevel {
    /// NIST Level 1 - equivalent to AES-128
    Level1,
    /// NIST Level 3 - equivalent to AES-192
    Level3,
    /// NIST Level 5 - equivalent to AES-256
    Level5,
}

/// Key pair for ML-KEM (Key Encapsulation Mechanism)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KemKeyPair {
    #[zeroize(skip)]
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
    #[zeroize(skip)]
    pub security_level: SecurityLevel,
}

/// Key pair for ML-DSA (Digital Signature Algorithm)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SigningKeyPair {
    #[zeroize(skip)]
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
    #[zeroize(skip)]
    pub security_level: SecurityLevel,
}

/// Represents an encrypted file structure
#[derive(Debug)]
pub struct EncryptedFile {
    pub header_bytes: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub encrypted_content: Vec<u8>,
    pub signature: Option<Vec<u8>>,
}
