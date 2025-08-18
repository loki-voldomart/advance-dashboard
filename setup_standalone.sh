#!/bin/bash

echo "🛡️  Setting up Standalone Cybersecurity System"
echo "================================================"

# Create necessary directories
mkdir -p models
mkdir -p datasets
mkdir -p logs

# Install Python dependencies
echo "📦 Installing Python dependencies..."
pip install -r requirements.txt

# Initialize local database
echo "🗄️  Initializing local database..."
python -c "from database.local_db import LocalCyberDB; db = LocalCyberDB()"

# Install Node.js dependencies
echo "📦 Installing Node.js dependencies..."
npm install

echo "✅ Setup complete!"
echo ""
echo "Next steps:"
echo "1. Place your cybersecurity dataset in ./datasets/"
echo "2. Run: python train_system.py"
echo "3. Run: python network_monitor.py"
echo "4. Run: npm run dev (for dashboard)"
echo ""
echo "🎯 Your system will detect: DoS, Port Scanning, Malware, Phishing"
