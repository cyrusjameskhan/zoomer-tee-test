# SNP TEE PoC - Minimal Container
# This container runs the attestation + KMS + signing workload

FROM python:3.12-slim

LABEL maintainer="TEE PoC"
LABEL description="SNP TEE Proof of Concept - Attestation + KMS + Signing"

# Install minimal dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Note: Running as root to access /dev/sev-guest
# In production, configure proper device permissions or use capability-based access

WORKDIR /app

# Copy requirements first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY snp_attestation.py .
COPY mock_kms.py .
COPY workload.py .
COPY verify_signature.py .
COPY entrypoint.sh .

RUN chmod +x entrypoint.sh workload.py verify_signature.py

# Default environment variables
ENV KMS_URL=http://localhost:8080
ENV KMS_PORT=8080
ENV MESSAGE="hello-world-snp-tee-poc"
ENV KMS_SECRET="poc-kms-secret-key-12345"
# Default test wallet key (DO NOT USE IN PRODUCTION)
ENV WALLET_PRIVATE_KEY="deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:${KMS_PORT}/health || exit 1

# Run the entrypoint which starts KMS and then runs workload
ENTRYPOINT ["/app/entrypoint.sh"]
