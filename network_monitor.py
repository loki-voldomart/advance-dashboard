#!/usr/bin/env python3
"""
Real-time Network Monitoring and Threat Detection
Monitors network traffic and detects attacks using trained ML models
"""

import time
import numpy as np
import pandas as pd
from datetime import datetime
import threading
import json
import random

from ml_engine.dataset_processor import CyberDatasetProcessor
from ml_engine.attack_detectors import CyberThreatDetectionSystem
from database.local_db import LocalCyberDB

class NetworkMonitor:
    def __init__(self):
        self.processor = CyberDatasetProcessor()
        self.detection_system = CyberThreatDetectionSystem()
        self.db = LocalCyberDB()
        self.is_monitoring = False
        
        # Load trained models and preprocessor
        self.load_system()
    
    def load_system(self):
        """Load trained models and preprocessor"""
        print("📂 Loading cybersecurity detection system...")
        
        # Load preprocessor
        if self.processor.load_preprocessor():
            print("✅ Preprocessor loaded")
        else:
            print("⚠️ Preprocessor not found - run train_system.py first")
            return False
        
        # Load ML models
        self.detection_system.load_all_models()
        
        # Check system status
        status = self.detection_system.get_system_status()
        if status['trained_models'] == 0:
            print("❌ No trained models found! Run train_system.py first")
            return False
        
        print(f"✅ System loaded: {status['trained_models']}/{status['total_models']} models ready")
        print(f"📊 Overall accuracy: {status['overall_accuracy']:.4f}")
        return True
    
    def simulate_network_traffic(self):
        """Simulate realistic network traffic for demonstration"""
        # This simulates network packets - in real deployment, you'd capture actual packets
        
        # Normal traffic patterns
        normal_ips = ['192.168.1.10', '192.168.1.20', '192.168.1.30', '10.0.0.5', '172.16.0.10']
        
        # Generate random network features similar to training data
        features = {
            'duration': random.uniform(0, 100),
            'src_bytes': random.randint(0, 10000),
            'dst_bytes': random.randint(0, 10000),
            'count': random.randint(1, 100),
            'srv_count': random.randint(1, 50),
            'serror_rate': random.uniform(0, 1),
            'srv_serror_rate': random.uniform(0, 1),
            'rerror_rate': random.uniform(0, 1),
            'srv_rerror_rate': random.uniform(0, 1),
            'same_srv_rate': random.uniform(0, 1),
            'diff_srv_rate': random.uniform(0, 1),
            'srv_diff_host_rate': random.uniform(0, 1),
            'dst_host_count': random.randint(1, 255),
            'dst_host_srv_count': random.randint(1, 100),
            'dst_host_same_srv_rate': random.uniform(0, 1),
            'dst_host_diff_srv_rate': random.uniform(0, 1),
            'dst_host_same_src_port_rate': random.uniform(0, 1),
            'dst_host_srv_diff_host_rate': random.uniform(0, 1),
            'dst_host_serror_rate': random.uniform(0, 1),
            'dst_host_srv_serror_rate': random.uniform(0, 1),
            'dst_host_rerror_rate': random.uniform(0, 1),
            'dst_host_srv_rerror_rate': random.uniform(0, 1)
        }
        
        # Occasionally inject suspicious patterns
        if random.random() < 0.1:  # 10% chance of suspicious activity
            attack_type = random.choice(['dos', 'port_scan', 'malware', 'phishing'])
            
            if attack_type == 'dos':
                # DoS pattern: high connection count, low duration
                features['count'] = random.randint(100, 1000)
                features['duration'] = random.uniform(0, 1)
                features['src_bytes'] = random.randint(0, 100)
                
            elif attack_type == 'port_scan':
                # Port scan pattern: many different services
                features['srv_count'] = random.randint(50, 200)
                features['diff_srv_rate'] = random.uniform(0.8, 1.0)
                features['dst_host_diff_srv_rate'] = random.uniform(0.8, 1.0)
                
            elif attack_type == 'malware':
                # Malware pattern: unusual byte patterns
                features['src_bytes'] = random.randint(10000, 100000)
                features['dst_bytes'] = random.randint(1000, 50000)
                features['serror_rate'] = random.uniform(0.5, 1.0)
                
            elif attack_type == 'phishing':
                # Phishing pattern: specific service targeting
                features['same_srv_rate'] = random.uniform(0.8, 1.0)
                features['srv_count'] = random.randint(1, 5)
        
        # Generate source/dest IPs
        source_ip = random.choice(normal_ips + ['203.0.113.1', '198.51.100.1', '192.0.2.1'])
        dest_ip = random.choice(normal_ips)
        
        return {
            'source_ip': source_ip,
            'dest_ip': dest_ip,
            'source_port': random.randint(1024, 65535),
            'dest_port': random.choice([80, 443, 22, 21, 25, 53, 110, 143]),
            'protocol': random.choice(['tcp', 'udp', 'icmp']),
            'packet_size': random.randint(64, 1500),
            'features': features
        }
    
    def extract_ml_features(self, network_data):
        """Extract features for ML prediction"""
        features = network_data['features']
        
        # Create feature vector matching training data
        feature_vector = []
        for col in self.processor.feature_columns:
            if col in features:
                feature_vector.append(features[col])
            else:
                feature_vector.append(0.0)  # Default value for missing features
        
        return np.array([feature_vector])
    
    def analyze_traffic(self, network_data):
        """Analyze network traffic for threats"""
        try:
            # Extract features
            X = self.extract_ml_features(network_data)
            
            # Scale features
            X_scaled = self.processor.scaler.transform(X)
            
            # Get threat predictions
            threat_scores = self.detection_system.analyze_network_traffic(X_scaled)
            
            # Determine if any threats detected
            threats_detected = []
            for attack_type, scores in threat_scores.items():
                confidence = float(scores[0])
                
                # Threshold for threat detection (adjust based on your needs)
                if confidence > 0.7:  # 70% confidence threshold
                    severity = 'critical' if confidence > 0.9 else 'high' if confidence > 0.8 else 'medium'
                    
                    threat = {
                        'attack_type': attack_type,
                        'confidence': confidence,
                        'severity': severity,
                        'source_ip': network_data['source_ip'],
                        'dest_ip': network_data['dest_ip'],
                        'port': network_data['dest_port']
                    }
                    threats_detected.append(threat)
            
            return threats_detected
            
        except Exception as e:
            print(f"⚠️ Analysis error: {str(e)}")
            return []
    
    def start_monitoring(self):
        """Start real-time network monitoring"""
        print("🚀 Starting real-time network monitoring...")
        print("Press Ctrl+C to stop")
        
        self.is_monitoring = True
        packet_count = 0
        threat_count = 0
        
        try:
            while self.is_monitoring:
                # Simulate network traffic (replace with real packet capture)
                network_data = self.simulate_network_traffic()
                packet_count += 1
                
                # Log network traffic
                self.db.add_network_log(
                    source_ip=network_data['source_ip'],
                    dest_ip=network_data['dest_ip'],
                    source_port=network_data['source_port'],
                    dest_port=network_data['dest_port'],
                    protocol=network_data['protocol'],
                    packet_size=network_data['packet_size'],
                    features=network_data['features']
                )
                
                # Analyze for threats
                threats = self.analyze_traffic(network_data)
                
                # Process detected threats
                for threat in threats:
                    threat_count += 1
                    
                    description = f"{threat['attack_type'].upper()} attack detected from {threat['source_ip']} targeting port {threat['port']}"
                    
                    # Add to database
                    threat_id = self.db.add_threat(
                        threat_type=threat['attack_type'],
                        severity=threat['severity'],
                        source_ip=threat['source_ip'],
                        description=description,
                        confidence_score=threat['confidence'],
                        target_ip=threat['dest_ip'],
                        port=threat['port']
                    )
                    
                    print(f"🚨 THREAT DETECTED #{threat_id}: {description} (Confidence: {threat['confidence']:.3f})")
                
                # Status update every 100 packets
                if packet_count % 100 == 0:
                    stats = self.db.get_network_stats()
                    print(f"📊 Processed {packet_count} packets, {threat_count} threats detected")
                    print(f"   Active threats: {stats['active_threats']}, System health: {stats['system_health']}%")
                
                time.sleep(0.1)  # Monitor every 100ms
                
        except KeyboardInterrupt:
            print("\n🛑 Monitoring stopped by user")
        except Exception as e:
            print(f"❌ Monitoring error: {str(e)}")
        finally:
            self.is_monitoring = False

def main():
    print("🛡️  STANDALONE NETWORK THREAT MONITOR")
    print("="*50)
    
    monitor = NetworkMonitor()
    
    if not hasattr(monitor.processor, 'feature_columns') or not monitor.processor.feature_columns:
        print("❌ System not properly trained!")
        print("🔧 Please run: python train_system.py")
        return
    
    print("✅ Detection system ready")
    print(f"🎯 Monitoring for: DoS, Port Scanning, Malware, Phishing")
    print(f"📊 Database: cybersecurity.db")
    
    monitor.start_monitoring()

if __name__ == "__main__":
    main()
