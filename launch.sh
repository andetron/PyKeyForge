#!/bin/bash

# Cryptography Tool Launcher
# Checks for virtual environment first, then tries to find suitable python

echo "=========================================="
echo "Cryptography Tool - Crypto Launcher"
echo "=========================================="

# 1. Check for dedicated virtual environment
if [ -f "./venv_crypto/bin/python3" ]; then
    echo "Found dedicated virtual environment (venv_crypto)."
    PYTHON_CMD="./venv_crypto/bin/python3"

# 2. Allow override via env var
elif [ ! -z "$PYTHON_CMD" ]; then
    echo "Using environment variable override."

# 3. Search for suitable python versions
else
    echo "Searching for suitable Python..."
    if command -v python3.14 &> /dev/null; then
        PYTHON_CMD="python3.14"
    elif command -v python3.13 &> /dev/null; then
        PYTHON_CMD="python3.13"
    elif command -v python3.12 &> /dev/null; then
        PYTHON_CMD="python3.12"
    elif command -v python3.11 &> /dev/null; then
        PYTHON_CMD="python3.11"
    else
        PYTHON_CMD="python3"
    fi
fi

echo "Using Python: $PYTHON_CMD"
FULL_PATH=$($PYTHON_CMD -c "import sys; print(sys.executable)")
echo "Interpreter path: $FULL_PATH"
echo ""

# Check dependencies
echo "Checking dependencies..."
$PYTHON_CMD -c "import cryptography; import Crypto; print('✓ Dependencies installed')" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "⚠️  Primary import check failed. Checking Cryptodome..."
    $PYTHON_CMD -c "import cryptography; import Cryptodome; print('✓ Dependencies installed (using Cryptodome)')" 2>/dev/null
    if [ $? -ne 0 ]; then
        echo "❌ Dependencies not installed!"
        echo "Creating virtual environment and installing dependencies..."
        if command -v python3.14 &> /dev/null; then
             BASE_PYTHON="python3.14"
        else
             BASE_PYTHON="python3"
        fi
        $BASE_PYTHON -m venv venv_crypto
        ./venv_crypto/bin/pip install -r requirements.txt
        echo "✅ Setup complete. Restarting with new environment..."
        exec ./venv_crypto/bin/python3 "$0"
    fi
fi

echo ""
echo "Running detailed backend tests..."
$PYTHON_CMD test_modules.py
if [ $? -ne 0 ]; then
    echo "❌ Backend tests failed!"
    exit 1
fi

echo ""
echo "Launching GUI..."
echo ""

$PYTHON_CMD main.py

EXIT_CODE=$?
if [ $EXIT_CODE -eq 134 ]; then
    echo ""
    echo "⚠️  CRASH DETECTED (Exit Code 134)"
    echo "----------------------------------"
    echo "The application crashed due to macOS 15 system library issues."
    echo "You are currently running: $($PYTHON_CMD --version)"
    echo ""
    echo "Troubleshooting:"
    echo "1. Ensure you have the latest Python installed from python.org"
    echo "2. Try running with 'python3.14' specifically if you have it."
elif [ $EXIT_CODE -ne 0 ]; then
    echo "App exited with error code: $EXIT_CODE"
fi
