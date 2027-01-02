# PT Smart Asia Energy - SIEM Blind Spot Simulation
# GitHub Remote Setup for Future Projects
# Author: Andro Reseller (androreseller@github.com)
# Date: 2027-01-02

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " GitHub Remote - Default Setup" -ForegroundColor Cyan
Write-Host "========================================`n" -ForegroundColor Cyan

$projectPath = $PWD.Path
$repoName = "DevSecOps"
$remoteUrl = "https://github.com/androreseller/$repoName.git"

# Step 1: Configure Git User (Global)
Write-Host "[1/3] Configuring Git User..." -ForegroundColor Yellow
git config --global user.name "Andro Reseller"
git config --global user.email "androreseller@github.com"
git config --global credential.helper store
Write-Host "    ✓ Git user configured" -ForegroundColor Green

# Step 2: Initialize Git (If not already)
Write-Host "`n[2/3] Initializing Git Repository..." -ForegroundColor Yellow
if (!(Test-Path "$projectPath\.git")) {
    git init
    git branch -M main
    Write-Host "    ✓ Git initialized" -ForegroundColor Green
} else {
    Write-Host "    ✓ Git already initialized" -ForegroundColor Green
}

# Step 3: Add GitHub Remote
Write-Host "`n[3/3] Adding GitHub Remote..." -ForegroundColor Yellow
$remoteExists = git remote -v | Select-String "origin" -Quiet
if ($remoteExists) {
    git remote set-url origin $remoteUrl
    Write-Host "    ✓ Remote URL updated to: $remoteUrl" -ForegroundColor Green
} else {
    git remote add origin $remoteUrl
    Write-Host "    ✓ Remote added: $remoteUrl" -ForegroundColor Green
}

# Configure tracking
git branch -u origin/main 2>$null
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host " Setup Complete!" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "`nRemote: $remoteUrl" -ForegroundColor White
Write-Host "User:   Andro Reseller <androreseller@github.com>" -ForegroundColor White
Write-Host "`nTo push:" -ForegroundColor Cyan
Write-Host "  git add ." -ForegroundColor Gray
Write-Host "  git commit -m 'Your message'" -ForegroundColor Gray
Write-Host "  git push -u origin main" -ForegroundColor Gray
Write-Host "`nThis remote is now the default for future projects!`n" -ForegroundColor Green
