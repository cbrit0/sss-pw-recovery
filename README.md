# CryptoShare Recovery

This project implements a multi-layer cryptographic system for secure secret splitting, encrypted distribution and verifiable recovery. It combines Shamir Secret Sharing (SSS) with Feldman Verifiable Secret Sharing (VSS), authenticated encryption and digital signatures to ensure confidentiality, integrity, authenticity and forward secrecy.

**Live Demo**: [https://sss-pw-recovery.fly.dev/]

## Architecture Overview

### Secret Splitting & Verifiability

The secret is transformed into a field element under the NIST P-256 curve order and split using SSS. Feldman VSS produces public commitments for polynomial coefficients, allowing anyone to verify share correctness without learning the secret.

### Secure Share Encryption

Each contact receives a uniquely encrypted share derived through an ephemeral ECDH exchange (SECP256R1). HKDF-SHA256 derives a per-share AES-256 key, and AES-GCM provides authenticated encryption with forward secrecy. Every share is protected independently.

### Identity Binding & Recovery Authentication

During recovery, each contact decrypts its share and signs a message binding the share, timestamp, session ID, and identity using Ed25519. The server verifies the signature, enforces a timestamp window, and validates the share using the public VSS commitments before reconstruction.

## System Flow
```
CryptoShare Recovery
|
├── 1. Key Setup per Contact
│     ├── Generate ECDH key pair (SECP256R1)
│     └── Generate Ed25519 signing key pair
|
├── 2. Secret Preparation and Splitting
│     ├── Convert secret → UTF-8 bytes → big-endian integer
│     ├── Create polynomial of degree (t − 1)
│     ├── Produce N Shamir shares
│     └── Generate Feldman VSS commitments (public)
|
├── 3. Per-Recipient Share Encryption
│     ├── Generate ephemeral EC key
│     ├── ECDH with recipient's ECDH public key
│     ├── Derive AES-256 key via HKDF-SHA256 (salt = 16 bytes)
│     └── Encrypt share using AES-GCM (nonce = 12 bytes)
|
├── 4. Distribution
│     ├── Each contact receives:
│     │     ├── encrypted share
│     │     └── their key pair (ECDH + Ed25519)
│     └── Server stores only:
│           ├── VSS commitments
│           ├── Ed25519 public keys
│           └── Contact metadata
|
└── 5. Recovery
      ├── Contacts upload encrypted packages
      ├── Decrypt share via ECDH + HKDF + AES-GCM
      ├── Sign share (Ed25519) with timestamp + session_id
      ├── Server verifies:
      │     ├── Signature validity
      │     ├── Timestamp window (anti-replay)
      │     └── VSS polynomial consistency
      └── Valid shares → Lagrange interpolation → secret recovered
```

## Cryptographic Parameters

| Purpose                  | Algorithm / Curve     | Parameters / Notes                     |
| ------------------------ | --------------------- | -------------------------------------- |
| Secret Splitting         | Shamir Secret Sharing | Field prime = NIST P-256 order (~2²⁵⁶) |
| Commitment Scheme        | Feldman VSS           | Curve: NIST P-256 (secp256r1)          |
| Key Exchange             | ECDH                  | Curve: SECP256R1                       |
| Key Derivation           | HKDF                  | Hash: SHA-256; Salt: 16 bytes          |
| Authenticated Encryption | AES-GCM               | Key: 256 bits; Nonce: 12 bytes         |
| Digital Signatures       | Ed25519               | Curve25519-based Edwards curve         |

## Example JSON Package

Below is an example of the structure of a distributed recovery package.

```json
{
  "version": "1.0",
  "generated_at": "<ISO-8601 timestamp>",
  "contact_info": {
    "name": "<string>",
    "email": "<string>",
    "share_index": <int>
  },
  "encrypted_share": {
    "data": "<hex-encoded encrypted payload>",
    "preview": "<short preview hex>"
  },
  "keys": {
    "ecdh_private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
    "ecdh_public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
    "signing_private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
    "signing_public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  }
}
```

## Installation

```bash
# Clone repository
git clone <repository-url>
cd sss-pw-recovery

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## Demo Scope Simplifications

This project is a demonstration prototype and intentionally includes several oversimplifications for instructional purposes:

* Exporting private keys in JSON files
* Storing unencrypted cryptographic material locally
* Using static configuration without hardware-backed key storage
* Omitting authentication, auditing and rate-limiting in the recovery process


## Inspiration

*  J. Brainard et al., “Fourth-factor authentication: somebody you know”
  [https://dl.acm.org/doi/10.1145/1180405.1180427](https://dl.acm.org/doi/10.1145/1180405.1180427)

* Google's Recovery Contacts system
  [https://blog.google/technology/safety-security/recovery-contacts-verify-google-account/](https://blog.google/technology/safety-security/recovery-contacts-verify-google-account/)
