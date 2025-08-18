#!/bin/bash

echo "Setting up Enterprise Cybersecurity Platform..."

# Create necessary directories
mkdir -p data models logs

# Install Python dependencies
echo "Installing Python dependencies..."
pip install -r requirements.txt

# Train ML models
echo "Training machine learning models..."
python ml_engine/train_models.py

# Set up database tables (if using Supabase)
echo "Database setup will be handled by the Next.js app"

echo ""
echo "Setup complete! You can now run:"
echo "1. npm run dev (for the dashboard)"
echo "2. sudo python network_monitor/packet_capture.py (for network monitoring)"
echo "3. python ml_engine/train_models.py (to retrain models)"
echo ""
echo "Dashboard will be available at: http://localhost:3000"
