"""
SNP Attestation Module - Interfaces with AMD SEV-SNP guest driver
Generates attestation reports via /dev/sev-guest
"""

import os
import struct
import hashlib
import secrets
from dataclasses import dataclass
from typing import Optional, Tuple
import ctypes

# SEV-SNP Guest IOCTL constants
SEV_GUEST_IOC_MAGIC = ord('S')
SNP_GET_REPORT = 0xC0105300  # _IOWR('S', 0x00, struct snp_guest_request_ioctl)

# Report request structure sizes
SNP_REPORT_USER_DATA_SIZE = 64
SNP_REPORT_SIZE = 4096  # Max attestation report size


@dataclass
class AttestationReport:
    """SNP Attestation Report"""
    raw_report: bytes
    user_data: bytes
    nonce: bytes
    
    def to_hex(self) -> str:
        return self.raw_report.hex()
    
    def get_measurement(self) -> bytes:
        """Extract launch measurement from report (bytes 144-191)"""
        if len(self.raw_report) >= 192:
            return self.raw_report[144:192]
        return b''


def generate_nonce() -> bytes:
    """Generate a cryptographically secure 32-byte nonce"""
    return secrets.token_bytes(32)


def create_user_data(nonce: bytes, additional_data: bytes = b'') -> bytes:
    """
    Create user data field for attestation request.
    Combines nonce with optional additional data, hashed to 64 bytes.
    """
    combined = nonce + additional_data
    # Hash to exactly 64 bytes (512 bits) using SHA-512
    return hashlib.sha512(combined).digest()


def get_snp_report(user_data: bytes, vmpl: int = 0) -> Optional[bytes]:
    """
    Request an SNP attestation report from the SEV guest driver.
    
    Args:
        user_data: 64 bytes of user-provided data to include in report
        vmpl: VM Privilege Level (0-3), typically 0 for most workloads
    
    Returns:
        Raw attestation report bytes, or None if unavailable
    """
    sev_guest_path = "/dev/sev-guest"
    
    if not os.path.exists(sev_guest_path):
        print(f"[WARN] {sev_guest_path} not found - running in simulation mode")
        return _simulate_snp_report(user_data)
    
    try:
        import fcntl
        
        # IOCTL calculation helpers (matching kernel definitions)
        _IOC_NRBITS = 8
        _IOC_TYPEBITS = 8
        _IOC_SIZEBITS = 14
        _IOC_NRSHIFT = 0
        _IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
        _IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
        _IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
        _IOC_READ = 2
        _IOC_WRITE = 1
        
        def _IOWR(type_char, nr, size):
            return ((_IOC_READ | _IOC_WRITE) << _IOC_DIRSHIFT) | \
                   (ord(type_char) << _IOC_TYPESHIFT) | \
                   (nr << _IOC_NRSHIFT) | \
                   (size << _IOC_SIZESHIFT)
        
        # Kernel structures using ctypes (ensures correct memory alignment)
        class SnpReportReq(ctypes.Structure):
            _fields_ = [
                ("report_data", ctypes.c_uint8 * 64),
                ("vmpl", ctypes.c_uint32),
                ("reserved", ctypes.c_uint8 * 28),
            ]
        
        class SnpReportResp(ctypes.Structure):
            _fields_ = [
                ("data", ctypes.c_uint8 * 4000),
            ]
        
        class SnpGuestRequestIoctl(ctypes.Structure):
            _fields_ = [
                ("msg_version", ctypes.c_uint8),
                ("req_data", ctypes.c_uint64),
                ("resp_data", ctypes.c_uint64),
                ("fw_err", ctypes.c_uint64),
            ]
        
        # Ensure user_data is exactly 64 bytes
        if len(user_data) != 64:
            user_data = hashlib.sha512(user_data).digest()
        
        # Build request structure
        req = SnpReportReq()
        for i in range(64):
            req.report_data[i] = user_data[i]
        req.vmpl = vmpl
        
        resp = SnpReportResp()
        
        # Build ioctl request structure
        ioctl_req = SnpGuestRequestIoctl()
        ioctl_req.msg_version = 1
        ioctl_req.req_data = ctypes.addressof(req)
        ioctl_req.resp_data = ctypes.addressof(resp)
        ioctl_req.fw_err = 0
        
        # Calculate ioctl number using proper struct size
        SNP_GET_REPORT = _IOWR('S', 0, ctypes.sizeof(SnpGuestRequestIoctl))
        
        print(f"[ATT] Opening {sev_guest_path} for SNP attestation...")
        
        fd = os.open(sev_guest_path, os.O_RDWR)
        try:
            # Perform the ioctl (pass struct directly, not a buffer)
            fcntl.ioctl(fd, SNP_GET_REPORT, ioctl_req)
            
            if ioctl_req.fw_err != 0:
                raise RuntimeError(f"Firmware error: 0x{ioctl_req.fw_err:x}")
            
            # Skip 32-byte header to get actual report (1184 bytes)
            HEADER_SIZE = 32
            report_data = bytes(resp.data)[HEADER_SIZE:HEADER_SIZE + 1184]
            
            print(f"[ATT] Real SNP attestation report generated!")
            return report_data
            
        finally:
            os.close(fd)
            
    except Exception as e:
        print(f"[WARN] Failed to access SEV guest driver: {e}")
        print("[INFO] Falling back to simulation mode for PoC")
        return _simulate_snp_report(user_data)


def _simulate_snp_report(user_data: bytes) -> bytes:
    """
    Simulate an SNP report for testing when real hardware isn't available.
    In production, this would be replaced with actual SEV-SNP hardware calls.
    """
    print("[SIM] Generating simulated SNP attestation report")
    
    # SNP Report structure (simplified simulation)
    # Real reports are ~1184 bytes with specific fields
    
    report = bytearray(1184)
    
    # Version (bytes 0-3)
    struct.pack_into('<I', report, 0, 2)  # Version 2
    
    # Guest SVN (bytes 4-7)
    struct.pack_into('<I', report, 4, 1)
    
    # Policy (bytes 8-15) - example policy
    struct.pack_into('<Q', report, 8, 0x30000)
    
    # Family ID (bytes 16-31)
    report[16:32] = hashlib.md5(b'snp-poc-family').digest()
    
    # Image ID (bytes 32-47)
    report[32:48] = hashlib.md5(b'snp-poc-image').digest()
    
    # VMPL (bytes 48-51)
    struct.pack_into('<I', report, 48, 0)
    
    # Signature algorithm (bytes 52-55) - ECDSA P-384
    struct.pack_into('<I', report, 52, 1)
    
    # Platform version (bytes 56-63)
    report[56:64] = b'\x01' * 8
    
    # Platform info (bytes 64-71)
    struct.pack_into('<Q', report, 64, 0x1)
    
    # Author key enable (bytes 72-75)
    struct.pack_into('<I', report, 72, 0)
    
    # Reserved (bytes 76-79)
    
    # Report data / User data (bytes 80-143) - 64 bytes
    if len(user_data) >= 64:
        report[80:144] = user_data[:64]
    else:
        report[80:80+len(user_data)] = user_data
    
    # Measurement (bytes 144-191) - 48 bytes launch digest
    measurement = hashlib.sha384(b'snp-poc-measurement-' + user_data).digest()
    report[144:192] = measurement
    
    # Host data (bytes 192-223)
    report[192:224] = hashlib.sha256(b'snp-poc-host-data').digest()
    
    # ID key digest (bytes 224-271)
    report[224:272] = hashlib.sha384(b'snp-poc-id-key').digest()
    
    # Author key digest (bytes 272-319)
    report[272:320] = hashlib.sha384(b'snp-poc-author-key').digest()
    
    # Report ID (bytes 320-351)
    report[320:352] = secrets.token_bytes(32)
    
    # Report ID MA (bytes 352-383)
    report[352:384] = secrets.token_bytes(32)
    
    # Reported TCB (bytes 384-391)
    struct.pack_into('<Q', report, 384, 0x03000000000008115)
    
    # Reserved (bytes 392-431)
    
    # Chip ID (bytes 432-495)
    report[432:496] = hashlib.sha512(b'snp-poc-chip-id').digest()
    
    # Committed TCB (bytes 496-503)
    struct.pack_into('<Q', report, 496, 0x03000000000008115)
    
    # Current build/minor/major (bytes 504-506)
    report[504] = 5  # build
    report[505] = 55  # minor  
    report[506] = 1   # major
    
    # Committed build/minor/major (bytes 508-510)
    report[508] = 5
    report[509] = 55
    report[510] = 1
    
    # Launch TCB (bytes 512-519)
    struct.pack_into('<Q', report, 512, 0x03000000000008115)
    
    # Reserved (bytes 520-671)
    
    # Signature (bytes 672-1183) - 512 bytes for ECDSA P-384 signature
    # In simulation, we create a deterministic "signature"
    sig_data = hashlib.sha512(bytes(report[:672]) + b'snp-poc-signing-key').digest()
    report[672:672+64] = sig_data
    report[672+64:672+128] = sig_data  # R and S components
    
    return bytes(report)


def request_attestation(additional_data: bytes = b'') -> AttestationReport:
    """
    High-level function to request an SNP attestation report.
    
    Args:
        additional_data: Optional data to bind to the attestation
        
    Returns:
        AttestationReport containing the raw report and metadata
    """
    nonce = generate_nonce()
    user_data = create_user_data(nonce, additional_data)
    
    print(f"[ATT] Requesting attestation with nonce: {nonce.hex()[:16]}...")
    
    raw_report = get_snp_report(user_data)
    
    if raw_report is None:
        raise RuntimeError("Failed to generate attestation report")
    
    print(f"[ATT] Generated attestation report: {len(raw_report)} bytes")
    
    return AttestationReport(
        raw_report=raw_report,
        user_data=user_data,
        nonce=nonce
    )


if __name__ == "__main__":
    # Test attestation generation
    print("Testing SNP attestation module...")
    report = request_attestation(b"test-workload")
    print(f"Report size: {len(report.raw_report)} bytes")
    print(f"User data: {report.user_data.hex()[:32]}...")
    print(f"Nonce: {report.nonce.hex()}")
    print(f"Measurement: {report.get_measurement().hex()}")
