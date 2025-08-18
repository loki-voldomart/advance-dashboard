#!/bin/bash

echo "Setting up Cybersecurity Backend..."

# Create necessary directories
mkdir -p database
mkdir -p logs
mkdir -p models

# Install Python dependencies
echo "Installing Python dependencies..."
pip install sqlite3 flask flask-cors python-dotenv

# Initialize database
echo "Initializing local database..."
python -c "from database.local_db import CyberSecurityDB; db = CyberSecurityDB(); print('Database setup complete!')"

# Create sample data
echo "Adding sample threat data..."
python -c "
from database.local_db import db
import json

# Add sample threats
threats = [
    {
        'threat_type': 'dos',
        'severity': 'critical',
        'source_ip': '192.168.1.100',
        'target_ip': '10.0.0.1',
        'port': 80,
        'description': 'High-volume DoS attack detected',
        'confidence_score': 0.95
    },
    {
        'threat_type': 'port_scan',
        'severity': 'medium',
        'source_ip': '203.0.113.45',
        'description': 'Port scanning activity detected',
        'confidence_score': 0.87
    }
]

for threat in threats:
    db.add_threat_event(threat)
    
print('Sample data added successfully!')
"

echo "Backend setup complete!"
