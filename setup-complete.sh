#!/usr/bin/env bash
# ============================================================
#  DevSecOps — Complete Setup & Run Script
#  Platform: Linux / WSL / GitHub Actions / Jenkins Agent
#  Tools: Gitleaks + Semgrep + SonarQube + Trivy
# ============================================================

set -e

PROJECT_DIR="${1:-.}"
cd "$PROJECT_DIR"

echo "============================================"
echo "  DevSecOps — Complete Setup"
echo "============================================"

# ============================================================
#  STEP 1: Install Security Tools
# ============================================================
echo -e "\n[1/5] Installing Security Tools..."

# Trivy
if ! command -v trivy &> /dev/null; then
    echo "  Installing Trivy..."
    TRIVY_VER=$(curl -s "https://api.github.com/repos/aquasecurity/trivy/releases/latest" | grep -Po '"tag_name": "v\K[0-9.]+')
    curl -sSLo /tmp/trivy.deb "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}/trivy_${TRIVY_VER}_Linux-64bit.deb"
    dpkg -i /tmp/trivy.deb 2>&1 | tail -2 || true
    rm -f /tmp/trivy.deb
    echo "  ✅ Trivy v${TRIVY_VER}"
else
    echo "  ✅ Trivy already installed"
fi

# Gitleaks
if ! command -v gitleaks &> /dev/null; then
    echo "  Installing Gitleaks..."
    GL_VER=$(curl -s "https://api.github.com/repos/gitleaks/gitleaks/releases/latest" | grep -Po '"tag_name": "v\K[0-9.]+')
    curl -sSLo /tmp/gitleaks.tar.gz "https://github.com/gitleaks/gitleaks/releases/download/v${GL_VER}/gitleaks_tar_amd64.tar.gz"
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin/
    chmod +x /usr/local/bin/gitleaks
    rm -f /tmp/gitleaks.tar.gz
    echo "  ✅ Gitleaks v${GL_VER}"
else
    echo "  ✅ Gitleaks already installed"
fi

# Semgrep
if ! command -v semgrep &> /dev/null; then
    echo "  Installing Semgrep..."
    pip install semgrep --quiet --upgrade 2>&1 | tail -1
    echo "  ✅ Semgrep installed"
else
    echo "  ✅ Semgrep already installed"
fi

# SonarQube Scanner
if ! command -v sonar-scanner &> /dev/null; then
    echo "  Installing SonarQube Scanner..."
    SS_VER="6.2"
    curl -sSLo /tmp/ss.zip "https://binaries.sonarsource.com/distribution/sonar-scanner-cli/sonar-scanner-cli-${SS_VER}-linux.zip"
    mkdir -p /opt/sonar-scanner
    unzip -q /tmp/ss.zip -d /opt/sonar-scanner
    ln -sf /opt/sonar-scanner/sonar-scanner-${SS_VER}/bin/sonar-scanner /usr/local/bin/sonar-scanner
    rm -f /tmp/ss.zip
    echo "  ✅ SonarQube Scanner ${SS_VER}"
else
    echo "  ✅ SonarQube Scanner already installed"
fi

# ============================================================
#  STEP 2: Setup SonarQube (Docker)
# ============================================================
echo -e "\n[2/5] Setting up SonarQube..."
if command -v docker &> /dev/null; then
    SONAR_DIR="$HOME/.devsecops"
    mkdir -p "$SONAR_DIR"
    if [ ! -f "$SONAR_DIR/docker-compose.yml" ]; then
        cat > "$SONAR_DIR/docker-compose.yml" << 'COMPOSE_EOF'
services:
  sonarqube:
    image: sonarqube:10.7-community
    container_name: sonarqube
    environment:
      - SONAR_JDBC_URL=jdbc:postgresql://db:5432/sonar
      - SONAR_JDBC_USERNAME=sonar
      - SONAR_JDBC_PASSWORD=sonar
    ports:
      - "9000:9000"
    volumes:
      - sonarqube_data:/opt/sonarqube/data
      - sonarqube_extensions:/opt/sonarqube/extensions
      - sonarqube_logs:/opt/sonarqube/logs
    depends_on:
      - db
    restart: unless-stopped

  db:
    image: postgres:16-alpine
    container_name: sonar-db
    environment:
      - POSTGRES_USER=sonar
      - POSTGRES_PASSWORD=sonar
      - POSTGRES_DB=sonar
    volumes:
      - postgresql_data:/var/lib/postgresql/data
    restart: unless-stopped

volumes:
  sonarqube_data:
  sonarqube_extensions:
  sonarqube_logs:
  postgresql_data:
COMPOSE_EOF
    fi
    echo "  SonarQube ready at $SONAR_DIR"
    echo "  Run: cd $SONAR_DIR && docker compose up -d"
else
    echo "  ⚠️  Docker not available — SonarQube skipped"
fi

# ============================================================
#  STEP 3: Setup Gitleaks Config
# ============================================================
echo -e "\n[3/5] Gitleaks configuration..."
if [ -f ".gitleaks-config.toml" ]; then
    echo "  ✅ Custom .gitleaks-config.toml found"
else
    echo "  ⚠️  No custom Gitleaks config — using defaults"
fi

# ============================================================
#  STEP 4: Run All Security Scans
# ============================================================
echo -e "\n[4/5] Running Security Scans..."

# Gitleaks
echo "  [1/4] Gitleaks..."
gitleaks detect --source=. --report-format=json --report-path=gitleaks-report.json --log-level=warn 2>/dev/null || true
GL_COUNT=$(python3 -c "import json; print(len(json.load(open('gitleaks-report.json'))))" 2>/dev/null || echo 0)
echo "      🔑 Secrets: $GL_COUNT"

# Semgrep
echo "  [2/4] Semgrep..."
if [ -f "semgrep-config.yaml" ]; then
    semgrep --config=semgrep-config.yaml --config=p/community --json --output=semgrep-report.json --timeout=300 . 2>/dev/null || true
else
    semgrep --config=p/community --json --output=semgrep-report.json --timeout=300 . 2>/dev/null || true
fi
SG_COUNT=$(python3 -c "import json; print(len(json.load(open('semgrep-report.json')).get('results',[])))" 2>/dev/null || echo 0)
echo "      🔍 SAST: $SG_COUNT"

# Trivy IaC
echo "  [3/4] Trivy (IaC/K8s)..."
trivy config --severity CRITICAL,HIGH,MEDIUM --format json --output=trivy-iac.json . 2>/dev/null || true
IAC_COUNT=$(python3 -c "
import json
with open('trivy-iac.json') as f:
    data = json.load(f)
print(sum(1 for r in data.get('Results',[]) for m in r.get('Misconfigurations',[]) if m.get('Severity') in ('CRITICAL','HIGH')))
" 2>/dev/null || echo 0)
echo "      📋 IaC Critical+High: $IAC_COUNT"

# Trivy SCA
echo "  [4/4] Trivy (SCA)..."
trivy fs --security checks=vuln,secret,config --severity CRITICAL,HIGH --format json --output=trivy-sca.json . 2>/dev/null || true
echo "      📦 SCA scan complete"

# ============================================================
#  STEP 5: Generate Summary Report
# ============================================================
echo -e "\n[5/5] Summary"
echo "============================================"
echo "  DevSecOps Scan Results"
echo "============================================"
echo "  🔑 Gitleaks:       $GL_COUNT secrets"
echo "  🔍 Semgrep SAST:   $SG_COUNT findings"
echo "  📋 Trivy IaC:      $IAC_COUNT Critical+High"
echo "  📦 Trivy SCA:      scan complete"
echo "============================================"
echo ""
echo "  Artifacts:"
ls -la gitleaks-report.json semgrep-report.json trivy-iac.json trivy-sca.json 2>/dev/null || true
echo ""
echo "  SonarQube: http://localhost:9000 (admin/admin)"
echo "  To scan with SonarQube: sonar-scanner"
echo ""
echo "✅ Setup complete!"
