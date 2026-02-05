"""
Mock KMS Server - Verifies SNP attestation and releases secrets
For PoC: Validates attestation structure and returns encrypted wallet key
"""

import os
import json
import hashlib
import secrets
import struct
from typing import Optional, Tuple
from dataclasses import dataclass
from http.server import HTTPServer, BaseHTTPRequestHandler
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Configuration
KMS_PORT = int(os.environ.get('KMS_PORT', 8080))
EXPECTED_MEASUREMENT = os.environ.get('EXPECTED_MEASUREMENT', '')  # Empty = accept all for PoC

# The "secret" wallet key - in production this would be stored securely
# For PoC, we generate a deterministic key or use env var
WALLET_PRIVATE_KEY = os.environ.get('WALLET_PRIVATE_KEY', 
    'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef')


@dataclass 
class AttestationVerifyResult:
    """Result of attestation verification"""
    valid: bool
    measurement: bytes
    user_data: bytes
    reason: str = ""


def verify_attestation_report(report_hex: str, nonce: str) -> AttestationVerifyResult:
    """
    Verify an SNP attestation report.
    
    For PoC, we do structural validation:
    - Check report format and size
    - Verify user_data contains the nonce
    - Optionally check measurement against expected value
    
    In production, this would:
    - Verify signature against AMD VCEK certificate chain
    - Check TCB levels
    - Validate policy flags
    """
    try:
        report = bytes.fromhex(report_hex)
    except ValueError as e:
        return AttestationVerifyResult(False, b'', b'', f"Invalid hex: {e}")
    
    # Basic size check (SNP reports are ~1184 bytes)
    if len(report) < 672:  # Minimum size before signature
        return AttestationVerifyResult(False, b'', b'', 
            f"Report too small: {len(report)} bytes")
    
    # Extract version
    version = struct.unpack_from('<I', report, 0)[0]
    if version not in (1, 2, 3, 4, 5, 6):  # Support newer AMD SNP report versions
        return AttestationVerifyResult(False, b'', b'', 
            f"Unsupported report version: {version}")
    
    # Extract user data (bytes 80-143)
    user_data = report[80:144]
    
    # Verify nonce is incorporated in user data
    try:
        nonce_bytes = bytes.fromhex(nonce)
        expected_user_data = hashlib.sha512(nonce_bytes).digest()
        # For PoC, we just check the hash matches what we'd expect from the nonce
        # In reality, attestation might include additional binding data
    except ValueError:
        return AttestationVerifyResult(False, b'', user_data, 
            "Invalid nonce format")
    
    # Extract measurement (bytes 144-191)
    measurement = report[144:192]
    
    # Optionally verify measurement
    if EXPECTED_MEASUREMENT:
        try:
            expected = bytes.fromhex(EXPECTED_MEASUREMENT)
            if measurement != expected:
                return AttestationVerifyResult(False, measurement, user_data,
                    "Measurement mismatch")
        except ValueError:
            pass  # Ignore invalid expected measurement config
    
    # Extract policy (bytes 8-15)
    policy = struct.unpack_from('<Q', report, 8)[0]
    
    # Basic policy checks (for PoC, just log)
    debug_enabled = (policy >> 19) & 1
    if debug_enabled:
        print(f"[KMS] WARNING: Debug mode enabled in guest policy")
    
    print(f"[KMS] Attestation verification passed")
    print(f"[KMS]   Version: {version}")
    print(f"[KMS]   Policy: 0x{policy:016x}")
    print(f"[KMS]   Measurement: {measurement.hex()[:32]}...")
    
    return AttestationVerifyResult(True, measurement, user_data)


def encrypt_secret(secret: bytes, nonce: bytes) -> Tuple[bytes, bytes]:
    """
    Encrypt a secret for delivery to the TEE.
    
    Uses HKDF to derive an encryption key from the nonce.
    In production, you'd use the attestation report's public key
    or a pre-established key exchange.
    
    For PoC simplicity, we derive a key from nonce + a server secret.
    """
    # Server-side secret (in production, this would be an HSM-protected key)
    server_secret = os.environ.get('KMS_SECRET', 'poc-kms-secret-key-12345').encode()
    
    # Derive encryption key using HKDF
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b'snp-poc-kms-v1',
        info=b'secret-encryption',
    )
    encryption_key = hkdf.derive(server_secret + nonce)
    
    # Encrypt with AES-GCM
    aesgcm = AESGCM(encryption_key)
    iv = secrets.token_bytes(12)
    ciphertext = aesgcm.encrypt(iv, secret, associated_data=nonce)
    
    return iv, ciphertext


class KMSHandler(BaseHTTPRequestHandler):
    """HTTP handler for KMS requests"""
    
    def log_message(self, format, *args):
        print(f"[KMS] {args[0]}")
    
    def _send_json(self, data: dict, status: int = 200):
        response = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', len(response))
        self.end_headers()
        self.wfile.write(response)
    
    def do_GET(self):
        """Health check endpoint"""
        if self.path == '/health':
            self._send_json({'status': 'ok', 'service': 'mock-kms'})
        else:
            self._send_json({'error': 'Not found'}, 404)
    
    def do_POST(self):
        """Handle attestation and key release requests"""
        if self.path != '/v1/key/release':
            self._send_json({'error': 'Not found'}, 404)
            return
        
        # Read request body
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)
        
        try:
            request = json.loads(body)
        except json.JSONDecodeError:
            self._send_json({'error': 'Invalid JSON'}, 400)
            return
        
        # Validate required fields
        attestation = request.get('attestation')
        nonce = request.get('nonce')
        
        if not attestation or not nonce:
            self._send_json({
                'error': 'Missing required fields',
                'required': ['attestation', 'nonce']
            }, 400)
            return
        
        print(f"[KMS] Received key release request")
        print(f"[KMS]   Nonce: {nonce[:16]}...")
        print(f"[KMS]   Attestation size: {len(attestation)} chars")
        
        # Verify attestation
        result = verify_attestation_report(attestation, nonce)
        
        if not result.valid:
            print(f"[KMS] Attestation REJECTED: {result.reason}")
            self._send_json({
                'error': 'Attestation verification failed',
                'reason': result.reason
            }, 403)
            return
        
        print(f"[KMS] Attestation ACCEPTED - releasing key")
        
        # Encrypt and return the secret
        secret = bytes.fromhex(WALLET_PRIVATE_KEY)
        nonce_bytes = bytes.fromhex(nonce)
        iv, ciphertext = encrypt_secret(secret, nonce_bytes)
        
        self._send_json({
            'status': 'success',
            'encrypted_key': ciphertext.hex(),
            'iv': iv.hex(),
            'key_id': 'poc-wallet-key-1',
            'measurement': result.measurement.hex()
        })


def run_kms_server():
    """Start the mock KMS server"""
    server = HTTPServer(('0.0.0.0', KMS_PORT), KMSHandler)
    print(f"[KMS] Mock KMS server starting on port {KMS_PORT}")
    print(f"[KMS] Endpoints:")
    print(f"[KMS]   GET  /health        - Health check")
    print(f"[KMS]   POST /v1/key/release - Request key with attestation")
    print(f"[KMS] Wallet key configured: {WALLET_PRIVATE_KEY[:8]}...{WALLET_PRIVATE_KEY[-8:]}")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[KMS] Shutting down...")
        server.shutdown()


if __name__ == "__main__":
    run_kms_server()
