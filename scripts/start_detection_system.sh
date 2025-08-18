#!/bin/bash

echo "🔒 Starting Cybersecurity Detection System"
echo "=========================================="

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "❌ This script must be run as root for network monitoring"
    echo "   Please run: sudo $0"
    exit 1
fi

# Check if models are trained
if [ ! -d "models" ] || [ ! -f "models/dos_random_forest.pkl" ]; then
    echo "⚠️  ML models not found. Training models first..."
    python3 train_models.py
    
    if [ $? -ne 0 ]; then
        echo "❌ Model training failed. Please check your datasets."
        exit 1
    fi
fi

# Create necessary directories
mkdir -p logs
mkdir -p database

# Set up Python path
export PYTHONPATH="${PYTHONPATH}:$(pwd)"

# Start the detection system
echo "🚀 Starting real-time threat detection..."
python3 detection_engine/real_time_monitor.py 2>&1 | tee logs/detection_system.log

echo "Detection system stopped."
