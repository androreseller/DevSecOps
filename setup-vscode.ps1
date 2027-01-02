# PT Smart Asia Energy - SIEM Blind Spot Simulation
# VS Code Setup Script
# Run this script to fully configure the project in VS Code

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " PT Smart Asia Energy - SIEM Setup" -ForegroundColor Cyan
Write-Host " VS Code Configuration" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$ErrorActionPreference = "Continue"
$projectPath = (Get-Item $PSScriptRoot).FullName

# Step 1: Create Virtual Environment
Write-Host "[1/5] Creating Python Virtual Environment..." -ForegroundColor Yellow
$venvPath = Join-Path $projectPath ".venv"

if (Test-Path $venvPath) {
    Write-Host "    Virtual environment already exists. Updating..." -ForegroundColor Green
    & "$venvPath\Scripts\Activate.ps1" 2>$null
    & "$venvPath\Scripts\python.exe" -m pip install --upgrade pip 2>&1 | Out-Null
} else {
    Write-Host "    Creating new virtual environment..." -ForegroundColor Green
    & python -m venv $venvPath
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    ERROR: Failed to create virtual environment" -ForegroundColor Red
        exit 1
    }
}

# Step 2: Install Dependencies
Write-Host "`n[2/5] Installing Python Dependencies..." -ForegroundColor Yellow
Write-Host "    This may take a few minutes..." -ForegroundColor Gray

$pythonExe = Join-Path $venvPath "Scripts\python.exe"
& $pythonExe -m pip install --upgrade pip 2>&1 | Out-Null

# Install from requirements.txt
if (Test-Path (Join-Path $projectPath "requirements.txt")) {
    $installOutput = & $pythonExe -m pip install -r (Join-Path $projectPath "requirements.txt") 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    Dependencies installed successfully!" -ForegroundColor Green
    } else {
        Write-Host "    Some packages may have failed. Check output above." -ForegroundColor Yellow
    }
} else {
    Write-Host "    requirements.txt not found. Installing core packages..." -ForegroundColor Yellow
    $corePackages = @("flask", "requests", "aiohttp", "numpy", "pandas", "jinja2", "debugpy")
    foreach ($pkg in $corePackages) {
        & $pythonExe -m pip install $pkg 2>&1 | Out-Null
    }
}

# Step 3: Verify Installation
Write-Host "`n[3/5] Verifying Installation..." -ForegroundColor Yellow
$pythonVersion = & $pythonExe --version 2>&1
Write-Host "    Python: $pythonVersion" -ForegroundColor Green

# Test imports
Write-Host "    Testing imports..." -ForegroundColor Gray
$testResult = & $pythonExe -c "
from config.settings import LOG_SOURCES, DETECTION_RULES
from engine.siem_engine import SIEMEngine
from simulation.log_sources import generate_log_event
from simulation.attackers import AttackSimulator
from simulation.synthetic_events import SyntheticEventGenerator
from monitoring.prometheus_metrics import PrometheusMetrics
from monitoring.health_monitor import SIEMHealthMonitor
from monitoring.alert_manager import AlertManager
from response.incident_response import IncidentResponse
from response.validation import E2EValidator
print('OK')
" 2>&1

if ($testResult -eq "OK") {
    Write-Host "    All modules imported successfully!" -ForegroundColor Green
} else {
    Write-Host "    Import errors detected. Check output above." -ForegroundColor Red
}

# Step 4: Install VS Code Extensions
Write-Host "`n[4/5] Installing VS Code Extensions..." -ForegroundColor Yellow
$extensions = @(
    "ms-python.python",
    "ms-python.vscode-pylance",
    "ms-python.flake8",
    "ms-python.black-formatter",
    "ms-toolsai.jupyter"
)

foreach ($ext in $extensions) {
    $installed = code --list-extensions 2>$null | Select-String $ext
    if ($installed) {
        Write-Host "    [OK] $ext" -ForegroundColor Green
    } else {
        Write-Host "    [INSTALL] $ext..." -ForegroundColor Yellow
        code --install-extension $ext 2>$null | Out-Null
    }
}

# Step 5: Quick Start Instructions
Write-Host "`n[5/5] Setup Complete!`n" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Quick Start Commands:" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "" -ForegroundColor White
Write-Host "  In VS Code, open the folder:" -ForegroundColor White
Write-Host "    File > Open Folder > C:\Users\ASUS\SIEM_Simulation" -ForegroundColor Gray
Write-Host "" -ForegroundColor White
Write-Host "  Or use the Workspace file:" -ForegroundColor White
Write-Host "    File > Open Workspace > .vscode\SIEM_Simulation.code-workspace" -ForegroundColor Gray
Write-Host "" -ForegroundColor White
Write-Host "  Press Ctrl+Shift+P to see these commands:" -ForegroundColor White
Write-Host "    > Run Task: Run Flask App" -ForegroundColor Green
Write-Host "    > Run Task: Run Demo Script" -ForegroundColor Green
Write-Host "    > Run Task: Open Dashboard in Browser" -ForegroundColor Green
Write-Host "    > Run Task: Install Dependencies" -ForegroundColor Green
Write-Host "" -ForegroundColor White
Write-Host "  Or run directly:" -ForegroundColor White
Write-Host "    cd C:\Users\ASUS\SIEM_Simulation" -ForegroundColor Gray
Write-Host "    python app.py" -ForegroundColor Cyan
Write-Host "    python demo.py" -ForegroundColor Cyan
Write-Host "" -ForegroundColor White
Write-Host "  Dashboard: http://localhost:5000" -ForegroundColor Magenta
Write-Host "========================================`n" -ForegroundColor Cyan
