# Security Policy

## Security Guarantees

QCrypt provides quantum-resistant encryption using NIST-standardized Post-Quantum Cryptography (PQC) algorithms. This document outlines the security guarantees, limitations, and best practices.

## Cryptographic Algorithms

### Post-Quantum Algorithms

#### ML-KEM (FIPS 203)
- **ML-KEM-512**: NIST Security Level 1 (comparable to AES-128)
  - Public key: 800 bytes
  - Ciphertext: 768 bytes
  - Shared secret: 32 bytes

- **ML-KEM-768**: NIST Security Level 3 (comparable to AES-192) **[RECOMMENDED]**
  - Public key: 1,184 bytes
  - Ciphertext: 1,088 bytes
  - Shared secret: 32 bytes

- **ML-KEM-1024**: NIST Security Level 5 (comparable to AES-256)
  - Public key: 1,568 bytes
  - Ciphertext: 1,568 bytes
  - Shared secret: 32 bytes

#### ML-DSA (FIPS 204)
- **ML-DSA-44**: NIST Security Level 2
  - Public key: 1,312 bytes
  - Signature: 2,420 bytes

- **ML-DSA-65**: NIST Security Level 3 **[RECOMMENDED]**
  - Public key: 1,952 bytes
  - Signature: 3,309 bytes

- **ML-DSA-87**: NIST Security Level 5
  - Public key: 2,592 bytes
  - Signature: 4,627 bytes

### Classical Algorithms

#### Authenticated Encryption
- **AES-256-GCM**: AEAD cipher providing confidentiality and authenticity
- **ChaCha20-Poly1305**: Alternative AEAD cipher, constant-time implementation

#### Key Derivation
- **Argon2**: Password-based key derivation (for key encryption)
- **SHA-256**: Cryptographic hashing (for message digests)

## Security Model

### Threat Model

QCrypt is designed to protect against:

1. **Quantum Computer Attacks**
   - Shor's algorithm (breaks RSA, ECDSA, DH)
   - Grover's algorithm (weakens symmetric crypto)

2. **Classical Attacks**
   - Chosen-plaintext attacks (CPA)
   - Chosen-ciphertext attacks (CCA)
   - Man-in-the-middle attacks (with signature verification)

3. **Implementation Attacks**
   - Memory safety vulnerabilities (via Rust)
   - Timing attacks (constant-time operations where possible)

### Out of Scope

QCrypt does NOT protect against:

1. **Side-Channel Attacks**
   - Power analysis
   - Electromagnetic emanations
   - Cache-timing attacks (partially mitigated)

2. **Physical Access Attacks**
   - Key extraction from memory
   - Cold boot attacks
   - Hardware tampering

3. **Social Engineering**
   - Phishing for keys or passwords
   - Malicious key substitution

4. **Malware**
   - Keyloggers
   - Screen capture
   - Process memory dumps

## Key Management

### Key Generation

- Keys are generated using the operating system's cryptographically secure random number generator (CSPRNG)
- Private keys are marked for zeroing on drop using Rust's `zeroize` crate
- Key files are created with restrictive permissions (600 for private keys, 644 for public keys)

### Key Storage

**Best Practices:**

1. **File Permissions**
   ```bash
   chmod 600 privatekey.key.json
   chmod 644 publickey.pub.json
   ```

2. **Password Protection**
   - Always use password protection for private keys (`-p` flag)
   - Use strong, unique passwords (minimum 20 characters recommended)
   - Passwords are hashed with Argon2 (memory-hard function)

3. **Key Backup**
   - Store backups on encrypted media
   - Use multiple backup locations
   - Test recovery procedures regularly

4. **Key Rotation**
   - Rotate keys annually or after suspected compromise
   - Maintain old keys for decrypting archived data

### Key Distribution

- Public keys can be freely distributed
- Verify public key authenticity through a separate channel
- Consider using a Public Key Infrastructure (PKI) for key distribution
- Digital signatures help verify sender authenticity

## Operational Security

### Password Guidelines

For key encryption passwords:
- Minimum 20 characters (recommended 32+)
- Mix of uppercase, lowercase, numbers, symbols
- Use a password manager
- Never reuse passwords
- Consider using passphrases (e.g., "correct-horse-battery-staple-quantum-safe")

### File Handling

1. **Before Encryption**
   - Verify recipient's public key fingerprint
   - Use secure channels for key exchange
   - Enable signatures for authenticity

2. **After Encryption**
   - Securely delete original files if needed (`-d` flag or `shred`)
   - Verify encrypted file integrity
   - Test decryption before deleting originals

3. **After Decryption**
   - Verify signatures when available
   - Check file integrity
   - Securely delete encrypted files if no longer needed

### Network Transfer

- Encrypted files can be safely transmitted over insecure channels
- Public keys should be exchanged through authenticated channels
- Consider additional transport encryption (TLS/SSH) as defense-in-depth

## Known Limitations

### Implementation Status

⚠️ **IMPORTANT**: This implementation has NOT undergone a formal third-party security audit.

**Known Limitations:**

1. **No Hardware Security Module (HSM) Support**
   - Private keys are stored in software
   - No hardware-backed key protection

2. **Limited Side-Channel Resistance**
   - Basic constant-time operations
   - Not hardened against advanced side-channel attacks
   - Power analysis not considered

3. **Memory Security**
   - Sensitive data may remain in memory
   - Swap/hibernation may leak keys
   - Limited protection against memory dumps

4. **No Key Escrow or Recovery**
   - Lost passwords cannot be recovered
   - No built-in key recovery mechanism

### Algorithm Limitations

1. **Standardization Status**
   - ML-KEM and ML-DSA are newly standardized (2024)
   - Long-term security depends on continued analysis
   - Future cryptanalysis may reveal weaknesses

2. **Key and Ciphertext Sizes**
   - Post-quantum keys are significantly larger than classical keys
   - Ciphertext expansion is notable
   - Signatures are larger than ECDSA

3. **Performance**
   - Slower than classical ECC for some operations
   - Higher memory requirements
   - CPU-intensive operations

## Security Best Practices

### For Users

1. ✅ Use Security Level 3 or 5 for sensitive data
2. ✅ Always password-protect private keys
3. ✅ Enable digital signatures for important files
4. ✅ Verify signatures when decrypting
5. ✅ Test decryption before deleting originals
6. ✅ Keep multiple encrypted backups
7. ✅ Store keys and encrypted data separately
8. ✅ Use secure key exchange channels
9. ✅ Rotate keys regularly
10. ✅ Monitor for security updates

### For Developers

1. ✅ Always use the latest version
2. ✅ Report security issues privately
3. ✅ Review code changes affecting cryptography
4. ✅ Run the full test suite
5. ✅ Follow Rust security guidelines
6. ✅ Use `cargo audit` to check dependencies
7. ✅ Keep dependencies updated
8. ✅ Never disable security features

## Vulnerability Disclosure

### Reporting Security Issues

**DO NOT** report security vulnerabilities through public GitHub issues.

Instead, email: security@example.com

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response Timeline

- **24 hours**: Initial acknowledgment
- **7 days**: Preliminary assessment
- **30 days**: Fix development and testing
- **90 days**: Public disclosure (coordinated)

### Security Updates

- Security patches are released as soon as possible
- Critical vulnerabilities trigger immediate releases
- All releases are signed
- Security advisories are published on GitHub

## Cryptographic Agility

QCrypt is designed for algorithm agility:

1. **Version Field**: File format includes version for future updates
2. **Algorithm ID**: Supports multiple algorithm variants
3. **Modular Design**: Easy to add new algorithms
4. **Forward Compatibility**: New versions can read old formats

### Future Considerations

As cryptographic research evolves:

1. New PQC algorithms may be added (e.g., HQC)
2. Hybrid classical+quantum schemes may be enhanced
3. Performance optimizations will be incorporated
4. Side-channel resistance will be improved

## Compliance and Standards

### Standards Followed

- **FIPS 203**: ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
- **FIPS 204**: ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
- **NIST SP 800-208**: Recommendation for Stateful Hash-Based Signature Schemes
- **RFC 5869**: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- **RFC 9106**: Argon2 Memory-Hard Function

### Recommendations

QCrypt follows cryptographic best practices from:
- NIST Post-Quantum Cryptography Project
- OWASP Cryptographic Storage Cheat Sheet
- IETF Cryptographic Forum Research Group (CFRG)

## Audit History

### Internal Reviews
- Code review: Completed
- Static analysis: Ongoing
- Dependency audit: Quarterly

### External Audits
- **Status**: Not yet audited
- **Planned**: Seeking funding for professional audit

## License and Warranty

QCrypt is provided "as-is" without warranty of any kind. See LICENSE files for details.

## References

- [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [ML-KEM Specification](https://csrc.nist.gov/pubs/fips/203/final)
- [ML-DSA Specification](https://csrc.nist.gov/pubs/fips/204/final)
- [Safe Curves](https://safecurves.cr.yp.to/)
- [OWASP Crypto Cheatsheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

---

**Last Updated**: October 2025
**Next Review**: January 2026
