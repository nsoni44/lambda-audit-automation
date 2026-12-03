#!/bin/bash

# Lambda Security Audit Setup Script
# This script sets up the environment and runs the audit

set -e

echo "🔐 Lambda Security Audit - Setup Script"
echo "========================================"

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "❌ Python 3 is not installed. Please install Python 3.7+"
    exit 1
fi

echo "✅ Python 3 found: $(python3 --version)"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    echo "✅ Virtual environment created"
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Install requirements
echo "Installing dependencies..."
pip install --upgrade pip > /dev/null
pip install -r requirements.txt > /dev/null
echo "✅ Dependencies installed"

# AWS access comes from your usual credential chain (profile, SSO, environment or role)
if [ $# -eq 0 ]; then
    echo ""
    echo "Tip: pass options through, for example: ./run_audit.sh --profile audit --region us-east-1"
fi

echo ""
echo "✅ Setup complete!"
echo ""
echo "Running Lambda Security Audit..."
echo "========================================"
echo ""

# Run the audit
python main.py "$@"
