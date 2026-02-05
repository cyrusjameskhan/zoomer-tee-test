# Google Cloud Confidential VM Deployment Script for SNP TEE PoC (PowerShell)
# This script creates a GCP Confidential VM with AMD SEV-SNP support

param(
    [string]$ProjectId = "",  # Will use current project if not specified
    [string]$Zone = "us-central1-a",
    [string]$VmName = "snp-tee-vm",
    [string]$MachineType = "n2d-standard-2",  # AMD EPYC, 2 vCPU, 8GB RAM
    [string]$ImageName = "snp-tee-poc"
)

# Don't stop on stderr (gcloud outputs info to stderr)
$ErrorActionPreference = "Continue"

# =====================================================
# HELPER FUNCTIONS
# =====================================================
function Write-LogInfo { param($Message) Write-Host "[INFO] $Message" -ForegroundColor Green }
function Write-LogWarn { param($Message) Write-Host "[WARN] $Message" -ForegroundColor Yellow }
function Write-LogError { param($Message) Write-Host "[ERROR] $Message" -ForegroundColor Red }

# =====================================================
# PREREQUISITES CHECK
# =====================================================
Write-LogInfo "Checking prerequisites..."

# Check gcloud CLI
try {
    $null = gcloud --version 2>$null
} catch {
    Write-LogError "Google Cloud SDK not found. Install from: https://cloud.google.com/sdk/docs/install"
    exit 1
}

# Get current project if not specified
if ([string]::IsNullOrEmpty($ProjectId)) {
    $ProjectId = gcloud config get-value project 2>$null
    if ([string]::IsNullOrEmpty($ProjectId)) {
        Write-LogError "No project set. Run: gcloud config set project YOUR_PROJECT_ID"
        exit 1
    }
}
Write-LogInfo "Using project: $ProjectId"

# Check if logged in
$account = gcloud config get-value account 2>$null
if ([string]::IsNullOrEmpty($account)) {
    Write-LogInfo "Not logged into GCP. Starting login..."
    gcloud auth login
}
Write-LogInfo "Logged in as: $account"

# =====================================================
# ENABLE REQUIRED APIS
# =====================================================
Write-LogInfo "Enabling required APIs..."
$null = gcloud services enable compute.googleapis.com --project=$ProjectId 2>&1
$null = gcloud services enable artifactregistry.googleapis.com --project=$ProjectId 2>&1
Write-LogInfo "APIs enabled"

# =====================================================
# CREATE CONFIDENTIAL VM WITH SEV-SNP
# =====================================================
Write-LogInfo "Creating Confidential VM with AMD SEV-SNP: $VmName"
Write-LogInfo "Zone: $Zone"
Write-LogInfo "Machine Type: $MachineType"

# Check if VM already exists
$existingVm = gcloud compute instances describe $VmName --zone=$Zone --project=$ProjectId 2>$null
if ($existingVm) {
    Write-LogWarn "VM $VmName already exists. Deleting..."
    gcloud compute instances delete $VmName --zone=$Zone --project=$ProjectId --quiet
}

# Create the Confidential VM
Write-LogInfo "Creating VM (this may take 1-2 minutes)..."
gcloud compute instances create $VmName `
    --project=$ProjectId `
    --zone=$Zone `
    --machine-type=$MachineType `
    --confidential-compute-type=SEV_SNP `
    --min-cpu-platform="AMD Milan" `
    --image-family=ubuntu-2204-lts `
    --image-project=ubuntu-os-cloud `
    --boot-disk-size=50GB `
    --boot-disk-type=pd-balanced `
    --maintenance-policy=TERMINATE `
    --tags=snp-tee-poc `
    --metadata=enable-oslogin=true

if ($LASTEXITCODE -ne 0) {
    Write-LogError "Failed to create VM. Check if Confidential VMs are available in $Zone"
    Write-LogInfo "Try a different zone: us-central1-a, us-east1-b, europe-west1-b"
    exit 1
}

# Get VM external IP
$VmIp = gcloud compute instances describe $VmName `
    --zone=$Zone `
    --project=$ProjectId `
    --format="get(networkInterfaces[0].accessConfigs[0].natIP)"

Write-LogInfo "VM created with IP: $VmIp"

# =====================================================
# WAIT FOR VM TO BE READY
# =====================================================
Write-LogInfo "Waiting for VM to be ready..."
Start-Sleep -Seconds 30

# =====================================================
# SETUP VM AND RUN WORKLOAD
# =====================================================
Write-LogInfo "Setting up Docker and running workload on VM..."

$SetupScript = @'
#!/bin/bash
set -e

echo "=============================================="
echo "SNP TEE PoC - GCP VM Setup"
echo "=============================================="

# Check for SEV-SNP
echo "[SETUP] Checking for AMD SEV-SNP support..."
if [ -e /dev/sev-guest ]; then
    echo "[SETUP] /dev/sev-guest FOUND - Real SNP attestation available!"
    ls -la /dev/sev*
else
    echo "[SETUP] /dev/sev-guest NOT FOUND"
    echo "[SETUP] Checking kernel SEV support..."
    dmesg | grep -i sev || true
fi

# Install Docker
echo "[SETUP] Installing Docker..."
sudo apt-get update
sudo apt-get install -y apt-transport-https ca-certificates curl software-properties-common
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /usr/share/keyrings/docker-archive-keyring.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/docker-archive-keyring.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io

echo "[SETUP] Docker installed successfully"
'@

# Run setup script
gcloud compute ssh $VmName `
    --zone=$Zone `
    --project=$ProjectId `
    --command=$SetupScript

# Copy project files to VM
Write-LogInfo "Copying project files to VM..."
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir

gcloud compute scp --recurse `
    "$ProjectDir\*" `
    "${VmName}:~/snp-tee-poc/" `
    --zone=$Zone `
    --project=$ProjectId

# Build and run on VM
Write-LogInfo "Building and running workload..."

$RunScript = @'
#!/bin/bash
set -e

cd ~/snp-tee-poc

echo "[BUILD] Building Docker image..."
sudo docker build -t snp-tee-poc .

echo ""
echo "=============================================="
echo "Running SNP TEE PoC on GCP Confidential VM"
echo "=============================================="
echo ""

if [ -e /dev/sev-guest ]; then
    echo "[RUN] Running with real SNP attestation..."
    sudo docker run --rm --device=/dev/sev-guest:/dev/sev-guest snp-tee-poc
else
    echo "[RUN] Running in simulation mode..."
    sudo docker run --rm snp-tee-poc
fi
'@

gcloud compute ssh $VmName `
    --zone=$Zone `
    --project=$ProjectId `
    --command=$RunScript

# =====================================================
# OUTPUT SUMMARY
# =====================================================
Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "DEPLOYMENT COMPLETE" -ForegroundColor Green
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Project:      $ProjectId"
Write-Host "VM Name:      $VmName"
Write-Host "Zone:         $Zone"
Write-Host "Machine Type: $MachineType"
Write-Host "External IP:  $VmIp"
Write-Host ""
Write-Host "To SSH into the VM:" -ForegroundColor Yellow
Write-Host "  gcloud compute ssh $VmName --zone=$Zone --project=$ProjectId"
Write-Host ""
Write-Host "To run the workload again:" -ForegroundColor Yellow
Write-Host "  gcloud compute ssh $VmName --zone=$Zone --project=$ProjectId --command='sudo docker run --rm --device=/dev/sev-guest:/dev/sev-guest snp-tee-poc'"
Write-Host ""
Write-Host "To clean up (delete VM):" -ForegroundColor Yellow
Write-Host "  gcloud compute instances delete $VmName --zone=$Zone --project=$ProjectId --quiet"
Write-Host ""
