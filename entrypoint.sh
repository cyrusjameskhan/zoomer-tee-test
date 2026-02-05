#!/bin/bash
# SNP TEE PoC Entrypoint
# Starts mock KMS in background, waits for it, then runs workload

set -e

echo "============================================================"
echo "SNP TEE PoC Container Starting"
echo "============================================================"
echo ""

# Check if we're running with SEV guest access
if [ -e /dev/sev-guest ]; then
    echo "[INIT] /dev/sev-guest DETECTED - Running in real SNP TEE!"
else
    echo "[INIT] /dev/sev-guest not found - Running in SIMULATION mode"
    echo "[INIT] (This is fine for initial PoC testing)"
fi
echo ""

# Start mock KMS in background
echo "[INIT] Starting mock KMS server on port ${KMS_PORT:-8080}..."
python /app/mock_kms.py &
KMS_PID=$!

# Wait for KMS to be ready
echo "[INIT] Waiting for KMS to be ready..."
for i in {1..30}; do
    if curl -s http://localhost:${KMS_PORT:-8080}/health > /dev/null 2>&1; then
        echo "[INIT] KMS is ready!"
        break
    fi
    if [ $i -eq 30 ]; then
        echo "[INIT] ERROR: KMS failed to start"
        exit 1
    fi
    sleep 0.5
done

echo ""

# Run the workload
echo "[INIT] Starting TEE workload..."
echo ""
python /app/workload.py
RESULT=$?

echo ""
echo "[INIT] Workload completed with exit code: $RESULT"

# Cleanup
kill $KMS_PID 2>/dev/null || true

exit $RESULT
