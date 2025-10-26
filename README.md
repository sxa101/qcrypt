# QCrypt - Quantum-Resistant Encryption CLI

A production-ready command-line tool for quantum-resistant file encryption using NIST-approved Post-Quantum Cryptography (PQC) algorithms.

## Features

- **Quantum-Resistant**: Uses NIST-standardized algorithms (ML-KEM and ML-DSA)
- **Hybrid Security**: Combines post-quantum and classical cryptography
- **Digital Signatures**: Optional file signing with ML-DSA
- **Multiple Security Levels**: Choose from NIST Security Levels 1, 3, or 5
- **Password Protection**: Secure private key encryption with Argon2
- **User-Friendly**: Simple CLI with progress indicators and clear error messages

## Algorithms

### Key Encapsulation Mechanism (KEM)
- **ML-KEM-512** (NIST Level 1) - Equivalent to AES-128 security
- **ML-KEM-768** (NIST Level 3) - Equivalent to AES-192 security
- **ML-KEM-1024** (NIST Level 5) - Equivalent to AES-256 security

Formerly known as CRYSTALS-Kyber, standardized as **FIPS 203**.

### Digital Signatures
- **ML-DSA-44** (NIST Level 2)
- **ML-DSA-65** (NIST Level 3)
- **ML-DSA-87** (NIST Level 5)

Formerly known as CRYSTALS-Dilithium, standardized as **FIPS 204**.

### Symmetric Encryption
- **AES-256-GCM** (default) - Fast and widely supported
- **ChaCha20-Poly1305** - Alternative AEAD cipher

## Installation

### From Source

```bash
git clone https://github.com/yourorg/qcrypt.git
cd qcrypt
cargo build --release
sudo cp target/release/qcrypt /usr/local/bin/
```

### Using Cargo

```bash
cargo install qcrypt
```

## Quick Start

### Complete Workflow Example

Here's a complete example showing key generation, encryption, and decryption:

```bash
# 1. Generate a KEM key pair for Alice (recipient)
qcrypt keygen -t kem -s 3 -o alice
# Creates: alice.pub.json (public key) and alice.key.json (private key)

# 2. Create a file to encrypt
echo "This is a secret quantum-resistant message!" > message.txt

# 3. Encrypt the file using Alice's public key
qcrypt encrypt -k alice.pub.json message.txt
# Creates: message.txt.qcrypt

# 4. Decrypt the file using Alice's private key
qcrypt decrypt -k alice.key.json message.txt.qcrypt decrypted.txt
# Creates: decrypted.txt (identical to original message.txt)

# 5. Verify the decrypted content
cat decrypted.txt
```

### Encryption with Digital Signatures

For authenticated encryption (proving the sender's identity):

```bash
# 1. Generate keys for both sender (Bob) and recipient (Alice)
qcrypt keygen -t kem -s 3 -o alice       # Alice's encryption keys
qcrypt keygen -t signing -s 3 -o bob     # Bob's signing keys

# 2. Bob encrypts and signs a document for Alice
qcrypt encrypt -k alice.pub.json -s bob.key.json document.pdf
# Creates: document.pdf.qcrypt (encrypted and signed)

# 3. Alice decrypts and verifies Bob's signature
qcrypt decrypt -k alice.key.json -v bob.pub.json document.pdf.qcrypt verified_document.pdf
# Output shows: ✓ Signature verified
```

### Example Output

**Key Generation:**
```
$ qcrypt keygen -t kem -s 3 -o mykey
Generating quantum-resistant key pair...
✓ KEM key pair generated successfully!
  Public key:  mykey.pub.json
  Private key: mykey.key.json

Security Level: Level 3 (equivalent to AES-192)
```

**Encryption:**
```
$ qcrypt encrypt -k mykey.pub.json secret.txt
Encrypting file with quantum-resistant cryptography...
  Loading recipient public key...
  Input file: secret.txt (48 bytes)
  Output file: secret.txt.qcrypt
  Cipher: AES-256-GCM

✓ File encrypted successfully!
  Output: secret.txt.qcrypt
```

**Decryption:**
```
$ qcrypt decrypt -k mykey.key.json secret.txt.qcrypt decrypted.txt
Decrypting file...
  Loading private key...
  Input file: secret.txt.qcrypt (1248 bytes)
  Output file: decrypted.txt

✓ File decrypted successfully!
  Output: decrypted.txt
```

## Common Use Cases

### 1. Simple File Encryption (Single User)
```bash
# Generate your keys once
qcrypt keygen -t kem -s 3 -o mykey

# Encrypt files
qcrypt encrypt -k mykey.pub.json sensitive_document.pdf
qcrypt encrypt -k mykey.pub.json passwords.txt

# Decrypt when needed
qcrypt decrypt -k mykey.key.json sensitive_document.pdf.qcrypt
qcrypt decrypt -k mykey.key.json passwords.txt.qcrypt
```

### 2. Sending Encrypted Files (Two Users)
```bash
# Alice generates her keys
qcrypt keygen -t kem -s 3 -o alice

# Alice shares alice.pub.json with Bob (safe to send via email/cloud)

# Bob encrypts a file for Alice using her public key
qcrypt encrypt -k alice.pub.json secret_report.docx
# Bob sends secret_report.docx.qcrypt to Alice

# Alice decrypts using her private key
qcrypt decrypt -k alice.key.json secret_report.docx.qcrypt
```

### 3. Authenticated Messages (With Signatures)
```bash
# Bob generates signing keys
qcrypt keygen -t signing -s 3 -o bob_signing

# Bob encrypts and signs for Alice
qcrypt encrypt -k alice.pub.json -s bob_signing.key.json contract.pdf

# Alice verifies it's really from Bob when decrypting
qcrypt decrypt -k alice.key.json -v bob_signing.pub.json contract.pdf.qcrypt
# Output shows: ✓ Signature verified (proves Bob signed it)
```

### 4. Backup Encryption
```bash
# Generate backup encryption keys
qcrypt keygen -t kem -s 5 -o backup_key

# Encrypt backups with maximum security
qcrypt encrypt -k backup_key.pub.json database_backup.sql
qcrypt encrypt -k backup_key.pub.json --cipher chacha20 large_archive.tar.gz

# Store backup_key.key.json in a safe location (not with backups!)

# Restore when needed
qcrypt decrypt -k backup_key.key.json database_backup.sql.qcrypt
```

### 5. Secure File Sharing with Team
```bash
# Each team member generates their keys
qcrypt keygen -t kem -s 3 -o alice
qcrypt keygen -t kem -s 3 -o bob
qcrypt keygen -t kem -s 3 -o charlie

# Members share their .pub.json files in a public directory

# To send file to Bob, use Bob's public key
qcrypt encrypt -k bob.pub.json quarterly_report.xlsx

# To send to multiple people, encrypt once per recipient
qcrypt encrypt -k alice.pub.json team_data.csv
qcrypt encrypt -k bob.pub.json team_data.csv
qcrypt encrypt -k charlie.pub.json team_data.csv
```

### 6. Password-Protected Keys for Extra Security
```bash
# Generate key with password protection
qcrypt keygen -t kem -s 3 -o secure_key --password
# Enter password: ********
# Confirm password: ********

# Decryption will require password
qcrypt decrypt -k secure_key.key.json important.txt.qcrypt
# Enter key password: ********
```

## Usage

### Key Generation

```bash
qcrypt keygen [OPTIONS]

Options:
  -t, --key-type <TYPE>          Key type: kem or signing
  -s, --security-level <LEVEL>   Security level: 1, 3, or 5 (default: 3)
  -o, --output <PATH>            Output path for key files
  -p, --password                 Encrypt private key with password
  -f, --format <FORMAT>          Output format: json (default: json)
```

**Examples:**

```bash
# Generate KEM keypair with Level 3 security (recommended default)
qcrypt keygen -t kem -s 3 -o ~/.qcrypt/mykey

# Generate Level 1 keypair (faster, smaller keys)
qcrypt keygen -t kem -s 1 -o fast_key

# Generate Level 5 keypair (maximum security, larger keys)
qcrypt keygen -t kem -s 5 -o max_security_key

# Generate signing keypair with password protection
qcrypt keygen -t signing -s 5 -o signing_key -p
# You'll be prompted to enter a password

# Generate signing keys for all security levels
qcrypt keygen -t signing -s 1 -o sign_level1
qcrypt keygen -t signing -s 3 -o sign_level3
qcrypt keygen -t signing -s 5 -o sign_level5
```

**Key Files:**
Each `keygen` command creates two files:
- `<name>.pub.json` - Public key (can be shared)
- `<name>.key.json` - Private key (keep secret!)

**Key Sizes:**
| Security Level | KEM Public Key | KEM Private Key | Signing Public Key | Signing Private Key |
|----------------|----------------|-----------------|--------------------|--------------------|
| Level 1 (ML-KEM-512) | 800 bytes | 1,632 bytes | 1,312 bytes | 2,560 bytes |
| Level 3 (ML-KEM-768) | 1,184 bytes | 2,400 bytes | 1,952 bytes | 4,000 bytes |
| Level 5 (ML-KEM-1024) | 1,568 bytes | 3,168 bytes | 2,592 bytes | 4,864 bytes |

### Encryption

```bash
qcrypt encrypt [OPTIONS] <INPUT> [OUTPUT]

Options:
  -k, --key <KEY_FILE>           Recipient's public key file (required)
  -s, --sign <SIGNING_KEY>       Sign with private key (optional)
  -c, --cipher <CIPHER>          Symmetric cipher: aes256-gcm, chacha20-poly1305
  -l, --security-level <LEVEL>   Security level (default: 3)
  -d, --delete                   Delete original after encryption
```

**Examples:**

```bash
# Basic encryption (creates message.txt.qcrypt)
qcrypt encrypt -k bob.pub.json message.txt

# Encrypt with custom output name
qcrypt encrypt -k bob.pub.json message.txt -o encrypted_message.qcrypt

# Encrypt with digital signature (authenticated encryption)
qcrypt encrypt -k bob.pub.json -s alice.key.json document.pdf
# Bob receives a file encrypted with his public key, signed by Alice

# Use ChaCha20-Poly1305 cipher instead of AES-256-GCM
qcrypt encrypt -k bob.pub.json --cipher chacha20-poly1305 data.bin

# Encrypt and delete original (secure delete workflow)
qcrypt encrypt -k bob.pub.json --delete sensitive.txt

# Encrypt multiple files
for file in *.txt; do
  qcrypt encrypt -k recipient.pub.json "$file"
done

# Encrypt with signing and custom cipher
qcrypt encrypt -k recipient.pub.json -s sender.key.json -c chacha20 report.pdf
```

**What Happens During Encryption:**
1. Loads recipient's public key
2. Generates random 256-bit symmetric key
3. Encrypts symmetric key using ML-KEM (post-quantum KEM)
4. Encrypts file content with AES-256-GCM or ChaCha20-Poly1305
5. (Optional) Signs the encrypted data with ML-DSA
6. Writes all data to `.qcrypt` file with 64-byte header

**Encrypted File Overhead:**
- ML-KEM-512: ~900 bytes overhead
- ML-KEM-768: ~1,200 bytes overhead
- ML-KEM-1024: ~1,700 bytes overhead
- Add ~3,300 bytes for Dilithium3 signature (if signing)

### Decryption

```bash
qcrypt decrypt [OPTIONS] <INPUT> [OUTPUT]

Options:
  -k, --key <KEY_FILE>           Private key file for decryption (required)
  -v, --verify <VERIFY_KEY>      Verify signature with public key (optional)
  -f, --force                    Overwrite existing output file
  -d, --delete                   Delete encrypted file after decryption
```

**Examples:**

```bash
# Basic decryption (output filename auto-detected by removing .qcrypt)
qcrypt decrypt -k mykey.key.json message.txt.qcrypt

# Decrypt with custom output filename
qcrypt decrypt -k mykey.key.json encrypted.qcrypt output.txt

# Decrypt with signature verification (IMPORTANT for signed files!)
qcrypt decrypt -k bob.key.json -v alice.pub.json document.pdf.qcrypt
# Verifies that Alice signed this file

# Decrypt file with password-protected private key
qcrypt decrypt -k protected_key.key.json message.qcrypt
# You'll be prompted for the key password

# Force overwrite existing output file
qcrypt decrypt -k mykey.key.json --force backup.qcrypt

# Decrypt and delete encrypted file (clean up workflow)
qcrypt decrypt -k mykey.key.json --delete message.txt.qcrypt

# Decrypt multiple files
for file in *.qcrypt; do
  qcrypt decrypt -k mykey.key.json "$file"
done

# Batch decrypt with signature verification
for file in *.qcrypt; do
  qcrypt decrypt -k recipient.key.json -v sender.pub.json "$file"
done
```

**What Happens During Decryption:**
1. Reads and parses 64-byte header from `.qcrypt` file
2. Loads private key (prompts for password if encrypted)
3. Decapsulates symmetric key using ML-KEM with private key
4. (Optional) Verifies ML-DSA signature if present
5. Decrypts file content using AES-256-GCM or ChaCha20-Poly1305
6. Writes plaintext to output file

**Important Notes:**
- Decryption requires the PRIVATE key (`.key.json` file)
- If file was signed during encryption, you should verify with `-v` flag
- Signature verification requires the sender's PUBLIC key
- Password-protected keys will prompt for password automatically

## Security Considerations

### Key Management
- Store private keys securely with file permissions set to 600
- Use password protection for private keys (`-p` flag)
- Never share private keys
- Back up your keys securely

### Security Levels
- **Level 1**: Fast, suitable for most use cases
- **Level 3**: Recommended default, good balance of security and performance
- **Level 5**: Maximum security, larger keys and signatures

### Best Practices
1. Always use the highest security level you can afford performance-wise
2. Enable digital signatures for important documents
3. Verify signatures when decrypting signed files
4. Use strong passwords for key encryption
5. Regularly rotate keys
6. Test your backups

## File Format

QCrypt uses a custom encrypted file format (`.qcrypt`):

```
┌─────────────────────────────────────┐
│ Header (64 bytes)                   │
│  - Magic: "QECRYPT1"                │
│  - Version, Algorithm IDs           │
│  - Lengths, Nonce                   │
├─────────────────────────────────────┤
│ KEM Ciphertext (variable)           │
│  - Encapsulated symmetric key       │
├─────────────────────────────────────┤
│ Encrypted Content (variable)        │
│  - AEAD encrypted file data         │
│  - Authentication tag               │
├─────────────────────────────────────┤
│ Digital Signature (optional)        │
│  - ML-DSA signature                 │
└─────────────────────────────────────┘
```

## Performance

Typical performance on modern hardware (AMD Ryzen/Intel Core i7):

| Operation | Security Level 1 | Security Level 3 | Security Level 5 |
|-----------|------------------|------------------|------------------|
| Key Generation (KEM) | ~0.1 ms | ~0.2 ms | ~0.3 ms |
| Key Generation (Signing) | ~0.5 ms | ~1.0 ms | ~2.0 ms |
| Encryption (10 MB) | ~50 ms | ~60 ms | ~70 ms |
| Decryption (10 MB) | ~50 ms | ~60 ms | ~70 ms |
| Signing | ~1 ms | ~2 ms | ~4 ms |
| Verification | ~0.5 ms | ~1 ms | ~2 ms |

*Note: Actual performance depends on CPU, file size, and system load.*

## Building from Source

### Prerequisites
- Rust 1.70 or later
- Cargo

### Build Steps

```bash
# Clone repository
git clone https://github.com/yourorg/qcrypt.git
cd qcrypt

# Build debug version
cargo build

# Build optimized release version
cargo build --release

# Run tests
cargo test

# Run benchmarks
cargo bench
```

## Testing

Run the test suite:

```bash
cargo test
```

Run with verbose output:

```bash
cargo test -- --nocapture
```

Test specific module:

```bash
cargo test crypto::keygen
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## Security Audit

This implementation has not yet undergone a formal third-party security audit. Use in production environments at your own risk.

If you discover a security vulnerability, please email: security@example.com

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

## References

- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203: ML-KEM (Kyber)](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: ML-DSA (Dilithium)](https://csrc.nist.gov/pubs/fips/204/final)
- [RustCrypto ML-KEM Implementation](https://github.com/RustCrypto/KEMs/tree/master/ml-kem)
- [RustCrypto ML-DSA Implementation](https://github.com/RustCrypto/signatures/tree/master/ml-dsa)

## Acknowledgments

Built using NIST-standardized post-quantum cryptography algorithms:
- ML-KEM (CRYSTALS-Kyber) - Key Encapsulation Mechanism
- ML-DSA (CRYSTALS-Dilithium) - Digital Signature Algorithm

Special thanks to the cryptography community and NIST for standardizing these algorithms.

## Quick Reference Card

### Most Common Commands

```bash
# Generate keys (do this once)
qcrypt keygen -t kem -s 3 -o mykey

# Encrypt a file
qcrypt encrypt -k recipient.pub.json filename.txt

# Decrypt a file
qcrypt decrypt -k mykey.key.json filename.txt.qcrypt

# Encrypt with signature
qcrypt encrypt -k recipient.pub.json -s mykey.key.json filename.txt

# Decrypt and verify signature
qcrypt decrypt -k mykey.key.json -v sender.pub.json filename.txt.qcrypt
```

### Key File Types
- `.pub.json` = Public key (shareable, for encryption)
- `.key.json` = Private key (secret, for decryption)

### Security Levels
- `-s 1` = Fast (ML-KEM-512, 800-byte public key)
- `-s 3` = Recommended (ML-KEM-768, 1,184-byte public key)
- `-s 5` = Maximum (ML-KEM-1024, 1,568-byte public key)

### Cipher Options
- `aes256-gcm` = Default, fastest (AES-256-GCM)
- `chacha20-poly1305` = Alternative (ChaCha20-Poly1305)

---

**Disclaimer**: This tool provides quantum-resistant encryption based on NIST-approved algorithms. While these algorithms are designed to resist quantum computer attacks, cryptography is constantly evolving. Always stay informed about the latest security recommendations.
