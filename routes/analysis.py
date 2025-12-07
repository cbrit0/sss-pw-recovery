from flask import Blueprint, render_template

analysis_bp = Blueprint('analysis', __name__)

@analysis_bp.route('/')
def security_analysis():
    tolerated = [
        {
            'title': 'Server Compromise',
            'description': 'Server stores only public metadata (VSS commitments + public keys). No secret material is exposed.',
            'level': 'High'
        },
        {
            'title': 'Compromise of (T-1) Contacts',
            'description': '< T Shamir shares reveal zero information about the secret. Guaranteed by information-theoretic security.',
            'level': 'High'
        },
        {
            'title': 'Passive Eavesdropping',
            'description': 'Encrypted shares use ephemeral ECDH + AES-256-GCM. Observers only see ciphertext.',
            'level': 'High'
        },
        {
            'title': 'Share Manipulation',
            'description': 'AES-GCM detects ciphertext tampering. Feldman VSS detects invalid shares via public commitments.',
            'level': 'High'
        },
        {
            'title': 'Identity Spoofing',
            'description': 'Contacts authenticate using Ed25519 signatures. Impersonation requires private signing keys.',
            'level': 'High'
        },
        {
            'title': 'Replay Attacks',
            'description': 'Session IDs, timestamps and contact binding prevent reuse of old shares.',
            'level': 'High'
        },
        {
            'title': 'Loss of (N-T) Packages',
            'description': 'Shamir threshold allows recovery as long as T packages remain.',
            'level': 'High'
        },
        {
            'title': 'MITM',
            'description': 'Signatures prevent key-substitution. AES-GCM authenticates ciphertext; forged shares fail VSS checks.',
            'level': 'High'
        },
        {
            'title': 'Brute-Force Attacks',
            'description': 'AES-256 keys derived via ECDH+HKDF make brute-force computationally infeasible.',
            'level': 'High'
        },
        {
            'title': 'Share Forgery',
            'description': 'Feldman VSS commitments detect forged or malformed shares via elliptic-curve checks.',
            'level': 'High'
        }
    ]

    non_tolerated = [
        {
            'title': 'Collusion of T+ Contacts',
            'description': 'T or more malicious contacts can reconstruct the secret. Inherent limit of threshold schemes.',
            'mitigation': 'Choose independent contacts, increase T, notify contacts when recovery is triggered.',
            'severity': 'Critical'
        },
        {
            'title': 'Private Key Compromise',
            'description': 'If attacker steals ECDH + Ed25519 private keys from T contacts, they can decrypt and impersonate.',
            'mitigation': 'Use HSM/secure storage, password-encrypted packages, device security.',
            'severity': 'Critical'
        },
        {
            'title': 'Social Engineering',
            'description': 'Attacker convinces T contacts to upload shares to a fake recovery endpoint.',
            'mitigation': 'Out-of-band verification, security training, cooldown period.',
            'severity': 'Critical'
        },
        {
            'title': 'Loss of >(N-T) Packages',
            'description': 'If too many package files are lost, the secret becomes mathematically unrecoverable.',
            'mitigation': 'Distributed backups, increase N, use automated reminders.',
            'severity': 'High'
        },
        {
            'title': 'Compromise During Recovery',
            'description': 'Malware or screen-capture on the recovery device can steal the reconstructed secret.',
            'mitigation': 'Secure boot.',
            'severity': 'High'
        },
        {
            'title': 'Side-Channel Attacks',
            'description': 'Timing, cache or power analysis may leak key material or shares on insecure devices.',
            'mitigation': 'Use constant-time libs, add timing noise.',
            'severity': 'Medium'
        },
        {
            'title': 'Insider',
            'description': 'A malicious contact with access to T+ packages can reconstruct the secret.',
            'mitigation': 'Choose independent, trustworthy contacts.',
            'severity': 'High'
        },
        {
            'title': 'DoS on Recovery',
            'description': 'Flooding or blocking the recovery endpoint prevents legitimate recovery.',
            'mitigation': 'Rate limiting, CAPTCHA, pre-authentication token, offline mode.',
            'severity': 'Medium'
        }
    ]


    improvements = [
        'Out-of-band verification (SMS/Email OTP) for contact share submission',
        'Strict rate limiting (e.g. max 3 recovery attempts per day)',
        'Time-locked recovery (minimum time since setup before allowed)',
        'Mandatory cooling-off period (24-48h) before recovery completes',
        'Push notifications to all contacts when a recovery session begins',
        'Use Pedersen VSS to eliminate leakage from Feldman commitments',
        'Share expiration and renewal reminders',
        'Dynamic threshold adjustment based on risk level',
        'HSM integration for private key storage',
        'Post-quantum migration (Kyber, Dilithium)',
    ]

    LEVEL_ORDER = {'High': 0, 'Medium': 1, 'Low': 2}
    SEVERITY_ORDER = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3}

    tolerated_sorted = sorted(tolerated, key=lambda x: LEVEL_ORDER.get(x['level'], 999))
    non_tolerated_sorted = sorted(non_tolerated, key=lambda x: SEVERITY_ORDER.get(x['severity'], 999))

    return render_template('analysis.html',
                         tolerated_attacks=tolerated_sorted,
                         non_tolerated_attacks=non_tolerated_sorted,
                         improvements=improvements)
