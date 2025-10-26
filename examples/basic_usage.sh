#!/bin/bash
# Example: Basic usage of qcrypt

set -e

echo "=== QCrypt Basic Usage Example ==="
echo

# Step 1: Generate keys
echo "1. Generating Alice's key pair..."
qcrypt keygen -t kem -s 3 -o alice_key
echo

echo "2. Generating Bob's key pair..."
qcrypt keygen -t kem -s 3 -o bob_key
echo

# Step 3: Create a test file
echo "3. Creating test file..."
echo "This is a secret message from Alice to Bob!" > secret_message.txt
echo "Content: $(cat secret_message.txt)"
echo

# Step 4: Alice encrypts the message for Bob
echo "4. Alice encrypts the message using Bob's public key..."
qcrypt encrypt -k bob_key.pub.json secret_message.txt
echo

# Step 5: Bob decrypts the message
echo "5. Bob decrypts the message using his private key..."
qcrypt decrypt -k bob_key.key.json secret_message.txt.qcrypt -o decrypted_message.txt
echo

# Step 6: Verify the decrypted content
echo "6. Verifying decrypted content..."
echo "Decrypted: $(cat decrypted_message.txt)"
echo

# Cleanup
echo "7. Cleaning up..."
rm -f alice_key.* bob_key.* secret_message.txt secret_message.txt.qcrypt decrypted_message.txt
echo

echo "=== Example completed successfully! ==="
