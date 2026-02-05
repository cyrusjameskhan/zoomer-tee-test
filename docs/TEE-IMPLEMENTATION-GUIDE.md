# TEE Implementation Guide: AMD SEV-SNP on Cloud

This document explains the Trusted Execution Environment (TEE) setup used in this project, including the specific technology, attestation flow, and how to replicate it for other applications.

## Technology Overview

### What We're Using

| Component | Technology | Details |
|-----------|------------|---------|
| **TEE Type** | AMD SEV-SNP | Secure Encrypted Virtualization - Secure Nested Paging |
| **CPU** | AMD EPYC 7003+ (Milan/Genoa) | 3rd/4th gen EPYC processors |
| **Attestation** | SNP Guest Reports | Hardware-signed attestation from AMD PSP |
| **Cloud Provider** | Google Cloud Platform | Confidential VMs (also available on Azure) |
| **VM Type** | `n2d-standard-2` | AMD EPYC with SEV-SNP enabled |
| **Device** | `/dev/sev-guest` | Linux kernel interface to SNP |

### AMD SEV-SNP Explained

AMD SEV-SNP (Secure Encrypted Virtualization - Secure Nested Paging) is a hardware-based TEE technology that:

1. **Encrypts VM memory** - Each VM has its own encryption key, managed by the AMD Secure Processor (PSP)
2. **Isolates from hypervisor** - Even the cloud provider cannot read VM memory
3. **Provides attestation** - Hardware-signed proof of the VM's state and code
4. **Prevents rollback attacks** - SNP adds integrity protection over older SEV versions

### Comparison with Other TEEs

| Feature | AMD SEV-SNP | Intel SGX | Intel TDX | AWS Nitro |
|---------|-------------|-----------|-----------|-----------|
| **Isolation unit** | Entire VM | Application enclave | Entire VM | Enclave in VM |
| **Memory encryption** | Full VM | Enclave only | Full VM | Enclave only |
| **Attestation** | AMD PSP signed | Intel signed | Intel signed | AWS signed |
| **Max memory** | Full VM RAM | ~256MB (SGX1) / ~1TB (SGX2) | Full VM RAM | Limited |
| **Code changes needed** | None (runs unmodified) | Significant (SDK) | None | Moderate (SDK) |
| **Cloud availability** | GCP, Azure | Azure, IBM, Alibaba | Azure (preview) | AWS only |

**Why AMD SEV-SNP?**
- Runs **unmodified applications** (no SDK needed)
- **Full VM isolation** (not just an enclave)
- **Wide cloud availability** (GCP, Azure)
- **Mature attestation** support

---

## Architecture

### System Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        AMD SEV-SNP Confidential VM                       │
│                     (Memory encrypted by AMD PSP)                        │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │                      Docker Container                            │    │
│  │  ┌─────────────────┐         ┌─────────────────┐                │    │
│  │  │   workload.py   │────────▶│   mock_kms.py   │                │    │
│  │  │                 │         │                 │                │    │
│  │  │ 1. Request      │         │ 1. Receive      │                │    │
│  │  │    attestation  │         │    attestation  │                │    │
│  │  │ 2. Send to KMS  │         │ 2. Verify       │                │    │
│  │  │ 3. Decrypt key  │         │    report       │                │    │
│  │  │ 4. Sign message │         │ 3. Release key  │                │    │
│  │  │ 5. Output       │         │    (encrypted)  │                │    │
│  │  └────────┬────────┘         └─────────────────┘                │    │
│  │           │                                                      │    │
│  │           ▼                                                      │    │
│  │  ┌─────────────────┐                                            │    │
│  │  │ /dev/sev-guest  │  ◀── SNP attestation device                │    │
│  │  └────────┬────────┘                                            │    │
│  └───────────┼──────────────────────────────────────────────────────┘    │
│              │                                                           │
│              ▼                                                           │
│  ┌─────────────────────────────────────────────────────────────────┐    │
│  │              AMD Secure Processor (PSP)                          │    │
│  │  • Manages VM encryption keys                                    │    │
│  │  • Signs attestation reports                                     │    │
│  │  • Verifiable via AMD certificate chain (VCEK)                   │    │
│  └─────────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
              ┌───────────────────────────────┐
              │      External Verifier        │
              │                               │
              │  • Verify signature matches   │
              │    expected address           │
              │  • Optionally verify SNP      │
              │    report against AMD VCEK    │
              └───────────────────────────────┘
```

### Attestation Flow

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   Workload   │     │ /dev/sev-    │     │   AMD PSP    │     │     KMS      │
│              │     │    guest     │     │  (Hardware)  │     │              │
└──────┬───────┘     └──────┬───────┘     └──────┬───────┘     └──────┬───────┘
       │                    │                    │                    │
       │ 1. Generate nonce  │                    │                    │
       │ (random 32 bytes)  │                    │                    │
       │                    │                    │                    │
       │ 2. ioctl(SNP_GET_  │                    │                    │
       │    REPORT, nonce)  │                    │                    │
       │───────────────────▶│                    │                    │
       │                    │ 3. Request report  │                    │
       │                    │    with user_data  │                    │
       │                    │───────────────────▶│                    │
       │                    │                    │                    │
       │                    │ 4. PSP creates     │                    │
       │                    │    report with:    │                    │
       │                    │    - Measurement   │                    │
       │                    │    - User data     │                    │
       │                    │    - Policy        │                    │
       │                    │    - SIGNATURE     │                    │
       │                    │◀───────────────────│                    │
       │                    │                    │                    │
       │ 5. Return 1184-byte│                    │                    │
       │    signed report   │                    │                    │
       │◀───────────────────│                    │                    │
       │                    │                    │                    │
       │ 6. POST /v1/key/release                 │                    │
       │    { attestation: <report>, nonce }     │                    │
       │─────────────────────────────────────────────────────────────▶│
       │                    │                    │                    │
       │                    │                    │ 7. Verify report:  │
       │                    │                    │    - Check version │
       │                    │                    │    - Verify nonce  │
       │                    │                    │    - Check measure │
       │                    │                    │    - (Prod: verify │
       │                    │                    │      AMD VCEK sig) │
       │                    │                    │                    │
       │ 8. Return encrypted key                 │                    │
       │    (only if attestation valid)          │                    │
       │◀─────────────────────────────────────────────────────────────│
       │                    │                    │                    │
       │ 9. Decrypt key     │                    │                    │
       │    in memory       │                    │                    │
       │                    │                    │                    │
       │ 10. Sign message   │                    │                    │
       │     with key       │                    │                    │
       │                    │                    │                    │
```

---

## SNP Attestation Report Structure

The SNP attestation report is a 1184-byte structure signed by the AMD PSP:

```
┌─────────────────────────────────────────────────────────────────────┐
│ Offset │ Size │ Field              │ Description                    │
├────────┼──────┼────────────────────┼────────────────────────────────┤
│ 0      │ 4    │ version            │ Report format version (5 on GCP)│
│ 4      │ 4    │ guest_svn          │ Guest Security Version Number  │
│ 8      │ 8    │ policy             │ Guest policy flags             │
│ 16     │ 16   │ family_id          │ Family ID of guest             │
│ 32     │ 16   │ image_id           │ Image ID of guest              │
│ 48     │ 4    │ vmpl               │ VM Privilege Level (0-3)       │
│ 52     │ 4    │ signature_algo     │ Signature algorithm (ECDSA)    │
│ 56     │ 8    │ platform_version   │ Platform TCB version           │
│ 64     │ 8    │ platform_info      │ Platform info flags            │
│ 72     │ 4    │ author_key_en      │ Author key enabled flag        │
│ 80     │ 64   │ report_data        │ USER DATA (your nonce hash)    │ ◀── You control this
│ 144    │ 48   │ measurement        │ Launch digest of guest         │ ◀── Code identity
│ 192    │ 32   │ host_data          │ Host-provided data             │
│ 224    │ 48   │ id_key_digest      │ ID key digest                  │
│ 272    │ 48   │ author_key_digest  │ Author key digest              │
│ 320    │ 32   │ report_id          │ Unique report identifier       │
│ 352    │ 32   │ report_id_ma       │ Report ID for migration agent  │
│ 384    │ 8    │ reported_tcb       │ Reported TCB version           │
│ 432    │ 64   │ chip_id            │ Unique chip identifier         │
│ 496    │ 8    │ committed_tcb      │ Committed TCB version          │
│ 504    │ 4    │ current_build      │ Firmware build number          │
│ 512    │ 8    │ launch_tcb         │ Launch TCB version             │
│ 672    │ 512  │ signature          │ ECDSA P-384 SIGNATURE          │ ◀── Hardware signed
└─────────────────────────────────────────────────────────────────────┘
```

### Key Fields for Verification

| Field | Purpose | How to Use |
|-------|---------|------------|
| `report_data` (80-143) | Contains hash of your nonce + data | Proves freshness, prevents replay |
| `measurement` (144-191) | SHA-384 of guest launch state | Proves code identity |
| `signature` (672-1183) | AMD PSP signature | Verify against VCEK certificate |
| `policy` (8-15) | Guest policy flags | Check debug mode, migration, etc. |

---

## Implementation Guide for Your Code

### Step 1: Access the SNP Device

```python
import os
import ctypes
import fcntl

SEV_GUEST_PATH = "/dev/sev-guest"

def check_snp_available():
    """Check if running in SNP TEE"""
    return os.path.exists(SEV_GUEST_PATH)

def get_snp_report(user_data: bytes) -> bytes:
    """
    Request an SNP attestation report.
    
    Args:
        user_data: 64 bytes of data to bind to the report
                   (typically hash of nonce + request data)
    
    Returns:
        1184-byte signed attestation report
    """
    if not check_snp_available():
        raise RuntimeError("SNP not available")
    
    # Define kernel structures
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
    
    # Build request
    req = SnpReportReq()
    for i, byte in enumerate(user_data[:64]):
        req.report_data[i] = byte
    req.vmpl = 0  # VM Privilege Level 0
    
    resp = SnpReportResp()
    
    ioctl_req = SnpGuestRequestIoctl()
    ioctl_req.msg_version = 1
    ioctl_req.req_data = ctypes.addressof(req)
    ioctl_req.resp_data = ctypes.addressof(resp)
    
    # Calculate ioctl number
    def _IOWR(type_char, nr, size):
        return ((3 << 30) | (ord(type_char) << 8) | nr | (size << 16))
    
    SNP_GET_REPORT = _IOWR('S', 0, ctypes.sizeof(SnpGuestRequestIoctl))
    
    # Make the call
    fd = os.open(SEV_GUEST_PATH, os.O_RDWR)
    try:
        fcntl.ioctl(fd, SNP_GET_REPORT, ioctl_req)
        # Skip 32-byte header, report is 1184 bytes
        return bytes(resp.data)[32:32+1184]
    finally:
        os.close(fd)
```

### Step 2: Create Attestation Request

```python
import secrets
import hashlib

def create_attestation_request(request_data: bytes = b'') -> tuple:
    """
    Create an attestation request with fresh nonce.
    
    Returns:
        (nonce, attestation_report)
    """
    # Generate fresh nonce (prevents replay attacks)
    nonce = secrets.token_bytes(32)
    
    # Combine nonce with request data and hash to 64 bytes
    user_data = hashlib.sha512(nonce + request_data).digest()
    
    # Get hardware attestation
    report = get_snp_report(user_data)
    
    return nonce, report
```

### Step 3: Send to KMS for Key Release

```python
import json
import urllib.request

def request_key_from_kms(kms_url: str, nonce: bytes, report: bytes) -> bytes:
    """
    Send attestation to KMS and receive key.
    
    The KMS should:
    1. Verify the report signature against AMD VCEK
    2. Check the measurement matches expected value
    3. Verify the nonce is in report_data
    4. Return encrypted key only if all checks pass
    """
    payload = {
        'attestation': report.hex(),
        'nonce': nonce.hex(),
    }
    
    req = urllib.request.Request(
        f"{kms_url}/v1/key/release",
        data=json.dumps(payload).encode(),
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    
    with urllib.request.urlopen(req) as response:
        data = json.loads(response.read())
    
    # Decrypt the key (implementation depends on your encryption scheme)
    encrypted_key = bytes.fromhex(data['encrypted_key'])
    iv = bytes.fromhex(data['iv'])
    
    return decrypt_key(encrypted_key, iv, nonce)
```

### Step 4: Use Key In-Memory Only

```python
def secure_operation(key: bytes, data: bytes) -> bytes:
    """
    Perform cryptographic operation with key.
    Key exists only in memory, never written to disk.
    """
    try:
        # Do your cryptographic operation
        result = sign_or_encrypt(key, data)
        return result
    finally:
        # Securely clear key from memory
        # (Python doesn't guarantee this, but it's best effort)
        key = b'\x00' * len(key)
        del key
```

---

## Deployment Options

### Option 1: Google Cloud Platform (Recommended)

```bash
# Create Confidential VM with SEV-SNP
gcloud compute instances create my-tee-vm \
    --zone=us-central1-a \
    --machine-type=n2d-standard-2 \
    --confidential-compute-type=SEV_SNP \
    --min-cpu-platform="AMD Milan" \
    --image-family=ubuntu-2204-lts \
    --image-project=ubuntu-os-cloud \
    --maintenance-policy=TERMINATE

# SSH in
gcloud compute ssh my-tee-vm --zone=us-central1-a

# Verify SNP is available
ls -la /dev/sev-guest
# Should show: crw------- 1 root root 10, 125 ... /dev/sev-guest
```

**Supported Regions:** us-central1, us-east1, europe-west1, asia-southeast1

**Supported Machine Types:**
- `n2d-standard-*` (general purpose)
- `n2d-highmem-*` (memory optimized)
- `n2d-highcpu-*` (compute optimized)
- `c2d-standard-*` (compute optimized)

### Option 2: Microsoft Azure

```bash
# Create Confidential VM with SEV-SNP
az vm create \
    --resource-group myRG \
    --name my-tee-vm \
    --image Canonical:0001-com-ubuntu-confidential-vm-jammy:22_04-lts-cvm:latest \
    --size Standard_DC2as_v5 \
    --security-type ConfidentialVM \
    --os-disk-security-encryption-type VMGuestStateOnly \
    --enable-secure-boot true \
    --enable-vtpm true \
    --generate-ssh-keys
```

**Supported VM Sizes:**
- `Standard_DC*as_v5` (general purpose)
- `Standard_DC*ads_v5` (with local SSD)
- `Standard_EC*as_v5` (memory optimized)
- `Standard_EC*ads_v5` (memory optimized + SSD)

### Option 3: Bare Metal (On-Premise)

Requirements:
- AMD EPYC 7003 (Milan) or 7004 (Genoa) processor
- Server motherboard with SEV-SNP support in BIOS
- Linux kernel 5.19+ with SEV-SNP guest support
- Updated AMD PSP firmware

```bash
# Check CPU support
grep -o 'sev[^ ]*' /proc/cpuinfo | sort -u
# Should show: sev sev_snp

# Check kernel support
dmesg | grep -i sev
# Should show: SEV-SNP supported
```

---

## Production Considerations

### 1. Verify AMD Certificate Chain (VCEK)

In production, verify the attestation report signature against AMD's VCEK certificate:

```python
def verify_report_signature(report: bytes) -> bool:
    """
    Verify report signature against AMD VCEK.
    
    Steps:
    1. Fetch VCEK certificate from AMD KDS
    2. Verify certificate chain (VCEK → ASK → ARK)
    3. Verify report signature using VCEK public key
    """
    # Extract chip_id from report (bytes 432-495)
    chip_id = report[432:496].hex()
    
    # Fetch VCEK from AMD Key Distribution Service
    # https://kdsintf.amd.com/vcek/v1/{product_name}/{chip_id}?...
    
    # Verify certificate chain
    # Verify signature
    pass
```

### 2. Measurement Verification

Lock down to specific code by verifying the measurement:

```python
# Expected measurement of your container/VM image
EXPECTED_MEASUREMENT = "14195fde36852b69f2ac17166ebf3223..."

def verify_measurement(report: bytes) -> bool:
    measurement = report[144:192].hex()
    return measurement == EXPECTED_MEASUREMENT
```

### 3. Policy Verification

Check the guest policy flags:

```python
def verify_policy(report: bytes) -> bool:
    import struct
    policy = struct.unpack_from('<Q', report, 8)[0]
    
    # Check debug mode is disabled
    debug_enabled = (policy >> 19) & 1
    if debug_enabled:
        return False  # Reject debug builds
    
    return True
```

### 4. Nonce Freshness

Prevent replay attacks:

```python
import time

NONCE_EXPIRY_SECONDS = 300  # 5 minutes

def verify_nonce(nonce: bytes, timestamp: int) -> bool:
    # Check nonce hasn't been used before
    if nonce in used_nonces:
        return False
    
    # Check timestamp is recent
    if abs(time.time() - timestamp) > NONCE_EXPIRY_SECONDS:
        return False
    
    # Store nonce to prevent replay
    used_nonces.add(nonce)
    return True
```

---

## Common Patterns

### Pattern 1: Secure Key Management

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Client    │     │  TEE (SNP)  │     │     KMS     │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       │ 1. Request signed │                   │
       │    transaction    │                   │
       │──────────────────▶│                   │
       │                   │                   │
       │                   │ 2. Get attestation│
       │                   │ 3. Request key    │
       │                   │──────────────────▶│
       │                   │                   │
       │                   │ 4. Verify & send  │
       │                   │◀──────────────────│
       │                   │                   │
       │                   │ 5. Sign tx in     │
       │                   │    memory         │
       │                   │                   │
       │ 6. Return signed  │                   │
       │    transaction    │                   │
       │◀──────────────────│                   │
```

### Pattern 2: Confidential Computing

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Data Owner │     │  TEE (SNP)  │     │  Verifier   │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       │ 1. Encrypt data   │                   │
       │    with TEE key   │                   │
       │──────────────────▶│                   │
       │                   │                   │
       │                   │ 2. Decrypt in TEE │
       │                   │ 3. Process data   │
       │                   │ 4. Create result  │
       │                   │    + attestation  │
       │                   │                   │
       │                   │ 5. Send result    │
       │                   │    + attestation  │
       │                   │──────────────────▶│
       │                   │                   │
       │                   │                   │ 6. Verify
       │                   │                   │    attestation
```

---

## Troubleshooting

### /dev/sev-guest not found

1. **Not a Confidential VM** - Recreate with `--confidential-compute-type=SEV_SNP`
2. **Wrong region** - SEV-SNP not available in all regions
3. **Kernel too old** - Need Linux 5.19+ with SEV guest support

```bash
# Check kernel version
uname -r

# Check kernel config
grep CONFIG_SEV_GUEST /boot/config-$(uname -r)
```

### Permission denied

```bash
# Run as root or with device access
sudo docker run --device=/dev/sev-guest ...

# Or add udev rule for non-root access
echo 'KERNEL=="sev-guest", MODE="0666"' | sudo tee /etc/udev/rules.d/99-sev.rules
sudo udevadm control --reload-rules
```

### Unsupported report version

Different AMD firmware versions produce different report versions:
- Version 1-2: Older AMD firmware
- Version 5: Current GCP/Azure firmware

Update your verification code to accept newer versions.

---

## References

- [AMD SEV-SNP ABI Specification](https://www.amd.com/system/files/TechDocs/56860.pdf)
- [AMD SEV API](https://www.amd.com/system/files/TechDocs/55766_SEV-KM_API_Specification.pdf)
- [Linux SEV Guest Driver](https://www.kernel.org/doc/html/latest/virt/coco/sev-guest.html)
- [GCP Confidential VMs](https://cloud.google.com/confidential-computing/confidential-vm/docs)
- [Azure Confidential VMs](https://learn.microsoft.com/en-us/azure/confidential-computing/)
- [AMD Key Distribution Service](https://kdsintf.amd.com/)

---

## Summary

To implement AMD SEV-SNP attestation in your application:

1. **Deploy to Confidential VM** (GCP `n2d-*` with SEV_SNP or Azure `DC*as_v5`)
2. **Access `/dev/sev-guest`** via ioctl to get attestation reports
3. **Generate nonce** for each attestation request (prevents replay)
4. **Send attestation to KMS** to receive keys/secrets
5. **KMS verifies** report signature, measurement, nonce, policy
6. **Use keys in-memory only** - never write to disk
7. **In production**: Verify AMD VCEK certificate chain
