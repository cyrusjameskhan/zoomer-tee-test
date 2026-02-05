# SNP TEE Proof of Concept

Minimal workload to validate AMD SEV-SNP TEE + KMS key release + wallet signing.

## What This Proves

1. **SNP attestation works** - Container generates attestation report via `/dev/sev-guest`
2. **KMS key release** - Mock KMS only releases wallet key after verifying attestation
3. **In-memory signing** - Key never written to disk, used only in memory
4. **External verification** - Signature can be verified outside the TEE

## Quick Start

### Build and Run

```bash
# Build the image
docker build -t snp-tee-poc .

# Run (simulation mode if no real SNP hardware)
docker run --rm snp-tee-poc

# Run with real SNP hardware (Matt's setup)
docker run --rm --device=/dev/sev-guest:/dev/sev-guest snp-tee-poc
```

### Using Docker Compose

```bash
# Simulation mode
docker-compose up --build

# Real SNP hardware
docker-compose -f docker-compose.yml -f docker-compose.snp.yml up --build
```

## Expected Output

```
============================================================
SNP TEE PoC Container Starting
============================================================

[INIT] /dev/sev-guest DETECTED - Running in real SNP TEE!
[INIT] Starting mock KMS server on port 8080...
[INIT] KMS is ready!

[INIT] Starting TEE workload...

============================================================
SNP TEE PoC Workload
============================================================
[WRK] KMS URL: http://localhost:8080
[WRK] Message to sign: 'hello-world-snp-tee-poc'

[STEP 1] Generating SNP attestation report...
[ATT] Requesting attestation with nonce: abc123...
[ATT] Generated attestation report: 1184 bytes

[STEP 2] Requesting key from KMS...
[KMS] Attestation ACCEPTED - releasing key
[WRK] Successfully decrypted key in memory

[STEP 3] Signing message in memory...
[WRK] Message signed successfully

[STEP 4] Workload complete - results below

============================================================
WORKLOAD RESULT
============================================================
{
  "success": true,
  "message": "hello-world-snp-tee-poc",
  "message_hash": "0x...",
  "signature": "0x...",
  "public_key": "0x...",
  "address": "0x..."
}
============================================================

✓ ATTESTATION: Generated and verified by KMS
✓ KEY RELEASE: Wallet key received only after attestation
✓ SIGNING: Message 'hello-world-snp-tee-poc' signed in-memory
✓ ADDRESS: 0x...
```

## Verify Signature Externally

Save the docker logs and verify:

```bash
# Capture output
docker run --rm snp-tee-poc > result.txt 2>&1

# Verify signature (run outside TEE)
pip install eth-keys pycryptodome
python verify_signature.py result.txt

# Or pipe directly
docker run --rm snp-tee-poc 2>&1 | python verify_signature.py --stdin
```

## Configuration (Environment Variables)

| Variable | Default | Description |
|----------|---------|-------------|
| `MESSAGE` | `hello-world-snp-tee-poc` | Message to sign |
| `WALLET_PRIVATE_KEY` | `deadbeef...` | Test private key (hex) |
| `KMS_SECRET` | `poc-kms-secret-key-12345` | Shared secret for key encryption |
| `KMS_PORT` | `8080` | Internal KMS port |

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     TEE Container                           │
│  ┌─────────────────┐    ┌─────────────────┐                │
│  │  workload.py    │───▶│  mock_kms.py    │                │
│  │                 │    │                 │                │
│  │  1. Generate    │    │  1. Verify      │                │
│  │     attestation │    │     attestation │                │
│  │  2. Request key │    │  2. Release key │                │
│  │  3. Sign msg    │    │     (encrypted) │                │
│  │  4. Output sig  │    │                 │                │
│  └────────┬────────┘    └─────────────────┘                │
│           │                                                 │
│           ▼                                                 │
│  ┌─────────────────┐                                        │
│  │ /dev/sev-guest  │  ◀── SNP attestation                  │
│  └─────────────────┘                                        │
└─────────────────────────────────────────────────────────────┘
                           │
                           ▼
              ┌─────────────────────┐
              │ External Verifier   │
              │ verify_signature.py │
              │                     │
              │ Confirms signature  │
              │ matches address     │
              └─────────────────────┘
```

## Files

- `snp_attestation.py` - SNP attestation via `/dev/sev-guest` (with simulation fallback)
- `mock_kms.py` - Mock KMS server that verifies attestation before releasing key
- `workload.py` - Main workload orchestrator
- `verify_signature.py` - External verification script
- `Dockerfile` - Container definition
- `entrypoint.sh` - Container startup script
- `docker-compose.yml` - Easy local testing
- `docker-compose.snp.yml` - Override for real SNP hardware

## Success Criteria

✅ Attestation report generated from inside container  
✅ KMS only releases key after attestation verification  
✅ Key never written to disk (memory only)  
✅ Signature verifies externally  

## Notes for Matt

- If `/dev/sev-guest` is detected, it will use real attestation
- If not, it runs in simulation mode (still validates the flow)
- The mock KMS is internal to the container for simplicity
- In production, KMS would be external with real attestation verification

## Deploy to Azure (Real SNP Hardware)

The easiest way to test with real AMD SEV-SNP hardware is using Azure Confidential VMs.

### Quick Deploy

```bash
# Windows (PowerShell)
cd azure
.\deploy.ps1

# Linux/Mac/WSL
cd azure
chmod +x deploy.sh
./deploy.sh
```

This creates an Azure Confidential VM with SEV-SNP support, builds the container, and runs the workload.

See [azure/README.md](azure/README.md) for detailed instructions and manual deployment steps.

### Supported Azure VM Sizes
- `Standard_DC2as_v5` (2 vCPU, 8GB RAM) - ~$0.09/hr
- `Standard_DC4as_v5` (4 vCPU, 16GB RAM) - ~$0.18/hr

## Documentation

See [docs/TEE-IMPLEMENTATION-GUIDE.md](docs/TEE-IMPLEMENTATION-GUIDE.md) for:
- Complete explanation of AMD SEV-SNP technology
- SNP attestation report structure (all 1184 bytes explained)
- Implementation guide for your own code
- Production considerations (VCEK verification, measurement locking)
- Deployment options (GCP, Azure, bare metal)
- Common patterns and troubleshooting

## Next Steps (After PoC Validates)

1. External KMS with real AMD VCEK certificate verification
2. Real wallet key management
3. Nosana integration
4. GPU workload support
