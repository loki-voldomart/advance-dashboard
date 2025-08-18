#!/bin/bash

echo "🛡️  Setting up your cybersecurity datasets..."

# Create data directory
mkdir -p data
mkdir -p models
mkdir -p logs

# Install required Python packages
echo "📦 Installing ML packages..."
pip install pandas numpy scikit-learn matplotlib seaborn joblib

# Set up dataset structure
echo "📊 Setting up dataset structure..."
echo "Please place your datasets in the ./data directory:"
echo "  - Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
echo "  - Dataset.csv (phishing detection)"
echo "  - UNSW-NB15_1.csv"

# Create sample data if datasets not found
if [ ! -f "data/Dataset.csv" ]; then
    echo "⚠️  Datasets not found. Please upload your CSV files to the ./data directory"
fi

echo "✅ Setup complete! Run 'python train_models.py' to start training"
