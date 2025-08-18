#!/bin/bash

echo "🔒 Starting Complete Cybersecurity Platform"
echo "=========================================="

# Check if running as root for network monitoring
if [ "$EUID" -ne 0 ]; then
    echo "⚠️  Network monitoring requires root privileges"
    echo "   Some features may be limited without root access"
fi

# Create necessary directories
mkdir -p logs
mkdir -p database
mkdir -p models
mkdir -p config

# Set up Python path
export PYTHONPATH="${PYTHONPATH}:$(pwd)"

# Check dependencies
echo "📋 Checking system dependencies..."

# Check Python packages
python3 -c "import sqlite3, pandas, numpy, sklearn, scapy" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "❌ Missing Python dependencies. Installing..."
    pip3 install -r requirements.txt
fi

# Check if models are trained
if [ ! -d "models" ] || [ ! -f "models/dos_random_forest.pkl" ]; then
    echo "🤖 ML models not found. Training models..."
    python3 train_models.py
    
    if [ $? -ne 0 ]; then
        echo "⚠️  Model training failed. System will use rule-based detection."
    fi
fi

# Run integration tests first
echo "🧪 Running integration tests..."
python3 tests/integration_tests.py

if [ $? -ne 0 ]; then
    echo "❌ Integration tests failed. Please check the system."
    read -p "Continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# Start the Next.js frontend in background
echo "🌐 Starting frontend dashboard..."
npm run dev > logs/frontend.log 2>&1 &
FRONTEND_PID=$!

# Wait for frontend to start
sleep 5

# Start the system orchestrator
echo "🚀 Starting system orchestrator..."
python3 system_orchestrator.py 2>&1 | tee logs/system.log &
SYSTEM_PID=$!

# Function to cleanup on exit
cleanup() {
    echo "🛑 Shutting down system..."
    kill $FRONTEND_PID 2>/dev/null
    kill $SYSTEM_PID 2>/dev/null
    wait
    echo "✅ System shutdown complete"
}

# Set trap for cleanup
trap cleanup EXIT INT TERM

echo "✅ Cybersecurity Platform is running!"
echo ""
echo "📊 Dashboard: http://localhost:3000"
echo "📝 Logs: tail -f logs/system.log"
echo "🔍 System Status: Check the dashboard or logs"
echo ""
echo "Press Ctrl+C to stop the system"

# Keep script running
wait $SYSTEM_PID
