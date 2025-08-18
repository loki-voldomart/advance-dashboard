import sqlite3
import json
from datetime import datetime
import os

class LocalCyberDB:
    def __init__(self, db_path="cybersecurity.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize local SQLite database with cybersecurity tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Threat events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat_type TEXT NOT NULL CHECK(threat_type IN ('dos', 'port_scan', 'malware', 'phishing')),
                severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
                source_ip TEXT NOT NULL,
                target_ip TEXT,
                port INTEGER,
                description TEXT NOT NULL,
                status TEXT DEFAULT 'active' CHECK(status IN ('active', 'blocked', 'investigating', 'resolved')),
                confidence_score REAL DEFAULT 0.0,
                detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                resolved_at TIMESTAMP
            )
        ''')
        
        # Network logs table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS network_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                source_ip TEXT NOT NULL,
                dest_ip TEXT NOT NULL,
                source_port INTEGER,
                dest_port INTEGER,
                protocol TEXT,
                packet_size INTEGER,
                flags TEXT,
                payload_size INTEGER,
                is_suspicious BOOLEAN DEFAULT 0,
                features TEXT -- JSON string of extracted features
            )
        ''')
        
        # ML models table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS ml_models (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                accuracy REAL,
                precision_score REAL,
                recall_score REAL,
                f1_score REAL,
                model_path TEXT,
                trained_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_active BOOLEAN DEFAULT 1
            )
        ''')
        
        # Defense actions table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS defense_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                threat_event_id INTEGER,
                action_type TEXT NOT NULL,
                target_ip TEXT,
                executed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                executed_by TEXT,
                status TEXT DEFAULT 'executed',
                details TEXT,
                FOREIGN KEY (threat_event_id) REFERENCES threat_events (id)
            )
        ''')
        
        conn.commit()
        conn.close()
        print(f"✅ Local database initialized: {self.db_path}")
    
    def add_threat(self, threat_type, severity, source_ip, description, confidence_score=0.0, target_ip=None, port=None):
        """Add new threat event to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO threat_events (threat_type, severity, source_ip, target_ip, port, description, confidence_score)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (threat_type, severity, source_ip, target_ip, port, description, confidence_score))
        
        threat_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return threat_id
    
    def get_active_threats(self, limit=50):
        """Get active threats from database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM threat_events 
            WHERE status = 'active' 
            ORDER BY detected_at DESC 
            LIMIT ?
        ''', (limit,))
        
        threats = cursor.fetchall()
        conn.close()
        
        # Convert to dict format
        columns = ['id', 'threat_type', 'severity', 'source_ip', 'target_ip', 'port', 
                  'description', 'status', 'confidence_score', 'detected_at', 'resolved_at']
        return [dict(zip(columns, threat)) for threat in threats]
    
    def add_network_log(self, source_ip, dest_ip, source_port, dest_port, protocol, packet_size, features=None):
        """Add network traffic log"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        features_json = json.dumps(features) if features else None
        
        cursor.execute('''
            INSERT INTO network_logs (source_ip, dest_ip, source_port, dest_port, protocol, packet_size, features)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (source_ip, dest_ip, source_port, dest_port, protocol, packet_size, features_json))
        
        conn.commit()
        conn.close()
    
    def get_network_stats(self):
        """Get network statistics"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Get total connections today
        cursor.execute('''
            SELECT COUNT(*) FROM network_logs 
            WHERE DATE(timestamp) = DATE('now')
        ''')
        total_connections = cursor.fetchone()[0]
        
        # Get active threats count
        cursor.execute("SELECT COUNT(*) FROM threat_events WHERE status = 'active'")
        active_threats = cursor.fetchone()[0]
        
        # Get blocked attacks count
        cursor.execute("SELECT COUNT(*) FROM defense_actions WHERE action_type = 'block_ip'")
        blocked_attacks = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'total_connections': total_connections,
            'active_threats': active_threats,
            'blocked_attacks': blocked_attacks,
            'system_health': max(85, 100 - (active_threats * 5))  # Simple health calculation
        }

# Initialize database instance
db = LocalCyberDB()
