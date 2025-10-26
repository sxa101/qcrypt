use thiserror::Error;

/// Custom error types for qcrypt
#[derive(Error, Debug)]
pub enum QCryptError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Base64 decode error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("Key generation failed: {0}")]
    KeyGeneration(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),

    #[error("Invalid file format: {0}")]
    InvalidFileFormat(String),

    #[error("Signature verification failed: {0}")]
    SignatureVerification(String),

    #[error("Authentication failed: integrity check did not pass")]
    AuthenticationFailed,

    #[error("Password required but not provided")]
    PasswordRequired,

    #[error("Invalid password")]
    InvalidPassword,

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("File too large: maximum size is {max} bytes, got {actual} bytes")]
    FileTooLarge { max: u64, actual: u64 },

    #[error("Invalid header: {0}")]
    InvalidHeader(String),
}

pub type Result<T> = std::result::Result<T, QCryptError>;
