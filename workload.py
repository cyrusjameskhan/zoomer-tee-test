#!/usr/bin/env python3
"""
SNP TEE PoC Workload
====================
Demonstrates the full attestation → KMS key fetch → wallet signing flow.

Flow:
1. Generate SNP attestation report via SEV guest driver
2. Send attestation + nonce to mock KMS
3. Receive encrypted wallet key (only released after attestation verification)
4. Decrypt key in-memory (never written to disk)
5. Sign a test message
6. Output signature + public key for external verification
"""

import os
import sys
import json
import hashlib
import time
import urllib.request
import urllib.error
from typing import Optional, Tuple
from dataclasses import dataclass

# Import our modules
from snp_attestation import request_attestation, AttestationReport
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Try to import eth_keys for secp256k1 signing, fall back to ecdsa
try:
    from eth_keys import keys as eth_keys
    from eth_keys.datatypes import PrivateKey
    USE_ETH_KEYS = True
except ImportError:
    from ecdsa import SigningKey, SECP256k1
    USE_ETH_KEYS = False

# Configuration
KMS_URL = os.environ.get('KMS_URL', 'http://localhost:8080')
MESSAGE_TO_SIGN = os.environ.get('MESSAGE', 'hello-world-snp-tee-poc')
KMS_SECRET = os.environ.get('KMS_SECRET', 'poc-kms-secret-key-12345')


@dataclass
class SigningResult:
    """Result of the signing operation"""
    message: str
    message_hash: str
    signature: str
    public_key: str
    address: str  # Ethereum-style address
    attestation_nonce: str
    success: bool
    error: Optional[str] = None


def decrypt_key(encrypted_key_hex: str, iv_hex: str, nonce: bytes) -> bytes:
    """
    Decrypt the key received from KMS.
    Uses the same HKDF derivation as the KMS server.
    """
    # Derive the same encryption key
    server_secret = KMS_SECRET.encode()
    
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'snp-poc-kms-v1',
        info=b'secret-encryption',
    )
    encryption_key = hkdf.derive(server_secret + nonce)
    
    # Decrypt with AES-GCM
    aesgcm = AESGCM(encryption_key)
    iv = bytes.fromhex(iv_hex)
    ciphertext = bytes.fromhex(encrypted_key_hex)
    
    plaintext = aesgcm.decrypt(iv, ciphertext, associated_data=nonce)
    return plaintext


def request_key_from_kms(attestation: AttestationReport) -> Tuple[bytes, dict]:
    """
    Request a key from the KMS by providing attestation.
    
    Returns:
        Tuple of (decrypted_key, full_response)
    """
    url = f"{KMS_URL}/v1/key/release"
    
    payload = {
        'attestation': attestation.to_hex(),
        'nonce': attestation.nonce.hex(),
        'timestamp': int(time.time())
    }
    
    print(f"[WRK] Requesting key from KMS at {url}")
    
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode('utf-8'),
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode())
    except urllib.error.HTTPError as e:
        error_body = e.read().decode()
        raise RuntimeError(f"KMS request failed ({e.code}): {error_body}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"Failed to connect to KMS: {e.reason}")
    
    if data.get('status') != 'success':
        raise RuntimeError(f"KMS returned error: {data.get('error', 'Unknown')}")
    
    print(f"[WRK] KMS returned encrypted key (key_id: {data.get('key_id')})")
    
    # Decrypt the key
    decrypted_key = decrypt_key(
        data['encrypted_key'],
        data['iv'],
        attestation.nonce
    )
    
    print(f"[WRK] Successfully decrypted key in memory")
    
    return decrypted_key, data


def sign_message(private_key_bytes: bytes, message: str) -> Tuple[str, str, str]:
    """
    Sign a message using the wallet private key (secp256k1/Ethereum-style).
    
    Returns:
        Tuple of (signature_hex, public_key_hex, ethereum_address)
    """
    # Create message hash (Ethereum-style: keccak256 of prefixed message)
    prefix = f"\x19Ethereum Signed Message:\n{len(message)}"
    prefixed_message = prefix.encode() + message.encode()
    
    # Use keccak256 for Ethereum compatibility
    from Crypto.Hash import keccak
    k = keccak.new(digest_bits=256)
    k.update(prefixed_message)
    message_hash = k.digest()
    
    if USE_ETH_KEYS:
        # Use eth_keys library
        private_key = PrivateKey(private_key_bytes)
        signature = private_key.sign_msg_hash(message_hash)
        
        public_key_hex = private_key.public_key.to_hex()
        address = private_key.public_key.to_checksum_address()
        signature_hex = signature.to_hex()
    else:
        # Fall back to ecdsa library
        sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
        vk = sk.get_verifying_key()
        
        signature = sk.sign_digest(message_hash, sigencode=lambda r, s, _: (r, s))
        r, s = signature
        
        # Format signature as hex (r || s || v where v=27 for even y, 28 for odd)
        signature_hex = f"0x{r:064x}{s:064x}1b"  # v=27 (0x1b)
        
        # Get public key and derive address
        public_key_bytes = vk.to_string()
        public_key_hex = f"0x{public_key_bytes.hex()}"
        
        # Ethereum address = last 20 bytes of keccak256(public_key)
        k = keccak.new(digest_bits=256)
        k.update(public_key_bytes)
        address = f"0x{k.digest()[-20:].hex()}"
    
    return signature_hex, public_key_hex, address


def run_workload() -> SigningResult:
    """
    Execute the complete TEE workload:
    1. Generate attestation
    2. Get key from KMS
    3. Sign message
    4. Return result
    """
    print("=" * 60)
    print("SNP TEE PoC Workload")
    print("=" * 60)
    print(f"[WRK] KMS URL: {KMS_URL}")
    print(f"[WRK] Message to sign: '{MESSAGE_TO_SIGN}'")
    print()
    
    try:
        # Step 1: Generate attestation
        print("[STEP 1] Generating SNP attestation report...")
        attestation = request_attestation(MESSAGE_TO_SIGN.encode())
        print(f"[WRK] Attestation generated, nonce: {attestation.nonce.hex()[:16]}...")
        print()
        
        # Step 2: Request key from KMS
        print("[STEP 2] Requesting key from KMS...")
        private_key, kms_response = request_key_from_kms(attestation)
        print(f"[WRK] Received key, measurement: {kms_response.get('measurement', 'N/A')[:32]}...")
        print()
        
        # Step 3: Sign the message
        print("[STEP 3] Signing message in memory...")
        signature, public_key, address = sign_message(private_key, MESSAGE_TO_SIGN)
        print(f"[WRK] Message signed successfully")
        print()
        
        # Create message hash for verification
        from Crypto.Hash import keccak
        prefix = f"\x19Ethereum Signed Message:\n{len(MESSAGE_TO_SIGN)}"
        prefixed_message = prefix.encode() + MESSAGE_TO_SIGN.encode()
        k = keccak.new(digest_bits=256)
        k.update(prefixed_message)
        message_hash = k.hexdigest()
        
        result = SigningResult(
            message=MESSAGE_TO_SIGN,
            message_hash=f"0x{message_hash}",
            signature=signature,
            public_key=public_key,
            address=address,
            attestation_nonce=attestation.nonce.hex(),
            success=True
        )
        
        # Clear the private key from memory
        private_key = b'\x00' * len(private_key)
        del private_key
        
        print("[STEP 4] Workload complete - results below")
        print()
        
        return result
        
    except Exception as e:
        print(f"[ERR] Workload failed: {e}")
        return SigningResult(
            message=MESSAGE_TO_SIGN,
            message_hash="",
            signature="",
            public_key="",
            address="",
            attestation_nonce="",
            success=False,
            error=str(e)
        )


def main():
    """Main entry point"""
    result = run_workload()
    
    # Output results as JSON for easy parsing
    print("=" * 60)
    print("WORKLOAD RESULT")
    print("=" * 60)
    
    output = {
        'success': result.success,
        'message': result.message,
        'message_hash': result.message_hash,
        'signature': result.signature,
        'public_key': result.public_key,
        'address': result.address,
        'attestation_nonce': result.attestation_nonce,
    }
    
    if result.error:
        output['error'] = result.error
    
    print(json.dumps(output, indent=2))
    print("=" * 60)
    
    # Also print human-readable summary
    if result.success:
        print()
        print("✓ ATTESTATION: Generated and verified by KMS")
        print(f"✓ KEY RELEASE: Wallet key received only after attestation")
        print(f"✓ SIGNING: Message '{result.message}' signed in-memory")
        print(f"✓ ADDRESS: {result.address}")
        print()
        print("To verify externally, use the signature and public key above")
        print("with any Ethereum signature verification tool.")
        return 0
    else:
        print()
        print(f"✗ WORKLOAD FAILED: {result.error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
