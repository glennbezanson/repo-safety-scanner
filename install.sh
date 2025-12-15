#!/bin/bash
# Repo Safety Scanner v2 - Installation Script
# One-command setup for all dependencies

set -e

echo "========================================"
echo "  Repo Safety Scanner v2 - Installer"
echo "========================================"
echo

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

success() { echo -e "${GREEN}✓${NC} $1"; }
warn() { echo -e "${YELLOW}⚠${NC} $1"; }
error() { echo -e "${RED}✗${NC} $1"; }

# Detect OS
OS="unknown"
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    OS="linux"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    OS="macos"
elif [[ "$OSTYPE" == "msys" ]] || [[ "$OSTYPE" == "cygwin" ]] || [[ "$OSTYPE" == "win32" ]]; then
    OS="windows"
fi

echo "Detected OS: $OS"
echo

# ============================================================================
# 1. Python Dependencies
# ============================================================================
echo "[1/5] Installing Python dependencies..."

# Check Python version
PYTHON_CMD="python3"
if ! command -v python3 &> /dev/null; then
    if command -v python &> /dev/null; then
        PYTHON_CMD="python"
    else
        error "Python not found. Please install Python 3.9+"
        exit 1
    fi
fi

PYTHON_VERSION=$($PYTHON_CMD -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "Python version: $PYTHON_VERSION"

# Create virtual environment if not exists
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    $PYTHON_CMD -m venv venv
fi

# Activate virtual environment
if [[ "$OS" == "windows" ]]; then
    source venv/Scripts/activate
else
    source venv/bin/activate
fi

# Upgrade pip
pip install --upgrade pip

# Install requirements
pip install -r requirements.txt

success "Python dependencies installed"
echo

# ============================================================================
# 2. TruffleHog
# ============================================================================
echo "[2/5] Installing TruffleHog..."

if command -v trufflehog &> /dev/null; then
    TRUFFLEHOG_VERSION=$(trufflehog --version 2>&1 | head -1)
    success "TruffleHog already installed: $TRUFFLEHOG_VERSION"
else
    echo "Installing TruffleHog..."

    if [[ "$OS" == "macos" ]]; then
        if command -v brew &> /dev/null; then
            brew install trufflehog
        else
            # Use official installer
            curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
        fi
    elif [[ "$OS" == "linux" ]]; then
        curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin
    elif [[ "$OS" == "windows" ]]; then
        # Windows - try scoop or choco
        if command -v scoop &> /dev/null; then
            scoop install trufflehog
        elif command -v choco &> /dev/null; then
            choco install trufflehog -y
        else
            warn "Please install TruffleHog manually:"
            echo "  https://github.com/trufflesecurity/trufflehog/releases"
        fi
    fi

    if command -v trufflehog &> /dev/null; then
        success "TruffleHog installed"
    else
        warn "TruffleHog installation may have failed - scanner will work without it"
    fi
fi
echo

# ============================================================================
# 3. Gitleaks (optional)
# ============================================================================
echo "[3/5] Installing Gitleaks (optional)..."

if command -v gitleaks &> /dev/null; then
    GITLEAKS_VERSION=$(gitleaks version 2>&1)
    success "Gitleaks already installed: $GITLEAKS_VERSION"
else
    echo "Installing Gitleaks..."

    if [[ "$OS" == "macos" ]]; then
        if command -v brew &> /dev/null; then
            brew install gitleaks
        fi
    elif [[ "$OS" == "linux" ]]; then
        # Try to download latest release
        GITLEAKS_VERSION="8.18.0"
        curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" | tar xz -C /usr/local/bin gitleaks 2>/dev/null || true
    elif [[ "$OS" == "windows" ]]; then
        if command -v scoop &> /dev/null; then
            scoop install gitleaks
        elif command -v choco &> /dev/null; then
            choco install gitleaks -y
        fi
    fi

    if command -v gitleaks &> /dev/null; then
        success "Gitleaks installed"
    else
        warn "Gitleaks not installed - scanner will work without it (TruffleHog provides primary coverage)"
    fi
fi
echo

# ============================================================================
# 4. spaCy Model (for Presidio PII detection)
# ============================================================================
echo "[4/5] Installing spaCy NLP model..."

# Check if model is already installed
if python -c "import spacy; spacy.load('en_core_web_lg')" 2>/dev/null; then
    success "spaCy en_core_web_lg model already installed"
else
    echo "Downloading spaCy model (this may take a few minutes)..."
    python -m spacy download en_core_web_lg

    if python -c "import spacy; spacy.load('en_core_web_lg')" 2>/dev/null; then
        success "spaCy model installed"
    else
        warn "Large model failed, trying smaller model..."
        python -m spacy download en_core_web_sm
    fi
fi
echo

# ============================================================================
# 5. Configuration
# ============================================================================
echo "[5/5] Setting up configuration..."

if [ ! -f "config.yaml" ]; then
    if [ -f "config.example.yaml" ]; then
        cp config.example.yaml config.yaml
        success "Created config.yaml from template"
        echo "    Edit config.yaml to add your company-specific patterns"
    fi
else
    success "config.yaml already exists"
fi

# Make scanner executable
chmod +x scanner.py 2>/dev/null || true

echo
echo "========================================"
echo "  Installation Complete!"
echo "========================================"
echo
echo "Quick start:"
echo "  1. Activate venv:  source venv/bin/activate"
echo "  2. Edit config:    nano config.yaml"
echo "  3. Run scanner:    ./scanner.py /path/to/repo"
echo
echo "Optional: Set up LLM analysis"
echo "  export ANTHROPIC_API_KEY=sk-ant-..."
echo "  # or"
echo "  export OPENAI_API_KEY=sk-..."
echo
echo "For more options: ./scanner.py --help"
echo
