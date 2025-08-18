#!/usr/bin/env python3
"""
Advanced Threat Detection Engine
Integrates ML models with network monitoring for real-time threat detection
"""

import numpy as np
import pandas as pd
import logging
import threading
import time
import json
import os
import sys
from datetime import datetime, timedelta
from collections import defaultdict, deque

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml_engine.attack_models import CyberAttackModels
from ml_engine.dataset_processor import CyberSecurityDataProcessor
from network_monitor.traffic_analyzer import NetworkTrafficAnalyzer
from database.local_db import CyberSecurityDB

class ThreatDetectionEngine:
    def __init__(self, db_path="database/cybersecurity.db", models_path="models"):
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.db = CyberSecurityDB(db_path)
        self.ml_models = CyberAttackModels()
        self.data_processor = CyberSecurityDataProcessor()
        self.traffic_analyzer = NetworkTrafficAnalyzer(db_path)
        
        # Load trained models
        self.models_loaded = False
        self.load_models(models_path)
        
        # Detection configuration
        self.detection_config = {
            'confidence_threshold': 0.7,
            'ensemble_voting': True,
            'real_time_analysis': True,
            'auto_response': True,
            'alert_threshold': 0.8
        }
        
        # Threat tracking
        self.active_threats = {}
        self.threat_history = deque(maxlen=10000)
        self.detection_stats = {
            'total_detections': 0,
            'dos_detections': 0,
            'port_scan_detections': 0,
            'malware_detections': 0,
            'phishing_detections': 0,
            'false_positives': 0,
            'true_positives': 0
        }
        
        # Real-time processing
        self.processing_queue = deque()
        self.processing_thread = threading.Thread(target=self.process_detection_queue, daemon=True)
        self.processing_thread.start()
        
        self.logger.info("Threat Detection Engine initialized")
    
    def load_models(self, models_path):
        """Load pre-trained ML models"""
        try:
            if os.path.exists(models_path):
                self.ml_models.load_models(models_path)
                self.data_processor.load_preprocessors(models_path)
                self.models_loaded = True
                self.logger.info("ML models loaded successfully")
            else:
                self.logger.warning(f"Models directory not found: {models_path}")
                self.logger.info("Run train_models.py first to train the models")
        except Exception as e:
            self.logger.error(f"Error loading models: {e}")
    
    def detect_threats(self, network_data):
        """Main threat detection function"""
        if not self.models_loaded:
            return self.fallback_detection(network_data)
        
        threats = []
        
        try:
            # Preprocess network data for ML models
            processed_data = self.data_processor.preprocess_network_data(network_data)
            
            if processed_data is None:
                return self.fallback_detection(network_data)
            
            # Run ML-based detection for each attack type
            for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
                threat = self.detect_attack_type(processed_data, attack_type, network_data)
                if threat:
                    threats.append(threat)
            
            # Add rule-based detection results
            rule_based_threats = self.traffic_analyzer.analyze_connection_threats(network_data)
            threats.extend(rule_based_threats)
            
            # Deduplicate and prioritize threats
            threats = self.deduplicate_threats(threats)
            threats = self.prioritize_threats(threats)
            
        except Exception as e:
            self.logger.error(f"Error in ML-based detection: {e}")
            threats = self.fallback_detection(network_data)
        
        # Process detected threats
        for threat in threats:
            self.process_threat(threat, network_data)
        
        return threats
    
    def detect_attack_type(self, processed_data, attack_type, original_data):
        """Detect specific attack type using ML models"""
        try:
            # Get prediction from ensemble
            prediction, confidence = self.ml_models.predict_attack(
                processed_data, attack_type, use_ensemble=self.detection_config['ensemble_voting']
            )
            
            if prediction[0] == 1 and confidence[0] >= self.detection_config['confidence_threshold']:
                # Create threat object
                threat = {
                    'type': attack_type,
                    'method': 'ml_ensemble',
                    'confidence': float(confidence[0]),
                    'severity': self.calculate_severity(attack_type, confidence[0]),
                    'source_ip': original_data.get('src_ip'),
                    'target_ip': original_data.get('dst_ip'),
                    'port': original_data.get('dst_port'),
                    'description': self.generate_threat_description(attack_type, confidence[0], original_data),
                    'timestamp': datetime.now(),
                    'features': self.extract_key_features(processed_data, attack_type)
                }
                
                return threat
        
        except Exception as e:
            self.logger.error(f"Error detecting {attack_type}: {e}")
        
        return None
    
    def fallback_detection(self, network_data):
        """Fallback rule-based detection when ML models unavailable"""
        return self.traffic_analyzer.analyze_connection_threats(network_data)
    
    def calculate_severity(self, attack_type, confidence):
        """Calculate threat severity based on type and confidence"""
        severity_mapping = {
            'dos': {0.7: 'high', 0.85: 'critical'},
            'port_scan': {0.7: 'medium', 0.85: 'high'},
            'malware': {0.7: 'high', 0.85: 'critical'},
            'phishing': {0.7: 'medium', 0.8: 'high'}
        }
        
        thresholds = severity_mapping.get(attack_type, {0.7: 'medium', 0.85: 'high'})
        
        for threshold in sorted(thresholds.keys(), reverse=True):
            if confidence >= threshold:
                return thresholds[threshold]
        
        return 'low'
    
    def generate_threat_description(self, attack_type, confidence, network_data):
        """Generate human-readable threat description"""
        descriptions = {
            'dos': f"DoS attack detected with {confidence:.1%} confidence from {network_data.get('src_ip', 'unknown')}",
            'port_scan': f"Port scanning activity detected with {confidence:.1%} confidence targeting {network_data.get('dst_ip', 'unknown')}",
            'malware': f"Malware communication detected with {confidence:.1%} confidence on port {network_data.get('dst_port', 'unknown')}",
            'phishing': f"Phishing attempt detected with {confidence:.1%} confidence from {network_data.get('src_ip', 'unknown')}"
        }
        
        return descriptions.get(attack_type, f"Suspicious {attack_type} activity detected")
    
    def extract_key_features(self, processed_data, attack_type):
        """Extract key features that contributed to detection"""
        # This would extract the most important features for the specific attack type
        # Implementation depends on the feature importance from trained models
        return {
            'feature_vector_size': len(processed_data[0]) if len(processed_data) > 0 else 0,
            'attack_type': attack_type,
            'detection_method': 'ml_ensemble'
        }
    
    def deduplicate_threats(self, threats):
        """Remove duplicate threats"""
        seen_threats = set()
        unique_threats = []
        
        for threat in threats:
            # Create unique identifier for threat
            threat_id = (
                threat.get('type'),
                threat.get('source_ip'),
                threat.get('target_ip'),
                threat.get('port')
            )
            
            if threat_id not in seen_threats:
                seen_threats.add(threat_id)
                unique_threats.append(threat)
        
        return unique_threats
    
    def prioritize_threats(self, threats):
        """Prioritize threats by severity and confidence"""
        severity_order = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        
        return sorted(threats, key=lambda t: (
            severity_order.get(t.get('severity', 'low'), 1),
            t.get('confidence', 0.0)
        ), reverse=True)
    
    def process_threat(self, threat, network_data):
        """Process detected threat"""
        try:
            # Store in database
            threat_id = self.store_threat(threat, network_data)
            threat['id'] = threat_id
            
            # Add to active threats
            self.active_threats[threat_id] = threat
            
            # Add to history
            self.threat_history.append(threat)
            
            # Update statistics
            self.update_detection_stats(threat)
            
            # Trigger automated response if configured
            if self.detection_config['auto_response']:
                self.trigger_automated_response(threat)
            
            # Send alerts if threshold met
            if threat.get('confidence', 0) >= self.detection_config['alert_threshold']:
                self.send_alert(threat)
            
            self.logger.info(f"Processed threat: {threat['type']} from {threat.get('source_ip')}")
            
        except Exception as e:
            self.logger.error(f"Error processing threat: {e}")
    
    def store_threat(self, threat, network_data):
        """Store threat in database"""
        threat_data = {
            'threat_type': threat['type'],
            'severity': threat.get('severity', 'medium'),
            'source_ip': threat.get('source_ip'),
            'target_ip': threat.get('target_ip'),
            'port': threat.get('port'),
            'description': threat.get('description', ''),
            'confidence_score': threat.get('confidence', 0.0),
            'detection_method': threat.get('method', 'unknown'),
            'raw_data': json.dumps(network_data)
        }
        
        return self.db.add_threat_event(threat_data)
    
    def update_detection_stats(self, threat):
        """Update detection statistics"""
        self.detection_stats['total_detections'] += 1
        
        attack_type = threat.get('type', 'unknown')
        stat_key = f"{attack_type}_detections"
        if stat_key in self.detection_stats:
            self.detection_stats[stat_key] += 1
    
    def trigger_automated_response(self, threat):
        """Trigger automated response to threat"""
        try:
            response_actions = []
            
            # Determine response based on threat type and severity
            if threat.get('severity') in ['critical', 'high']:
                if threat.get('type') == 'dos':
                    response_actions.append('block_ip')
                    response_actions.append('rate_limit')
                elif threat.get('type') == 'port_scan':
                    response_actions.append('block_ip')
                elif threat.get('type') == 'malware':
                    response_actions.append('quarantine')
                    response_actions.append('block_ip')
                elif threat.get('type') == 'phishing':
                    response_actions.append('block_domain')
            
            # Execute response actions
            for action in response_actions:
                self.execute_response_action(action, threat)
            
        except Exception as e:
            self.logger.error(f"Error in automated response: {e}")
    
    def execute_response_action(self, action, threat):
        """Execute specific response action"""
        try:
            action_data = {
                'threat_event_id': threat.get('id'),
                'action_type': action,
                'target_ip': threat.get('source_ip'),
                'executed_by': 'automated_system',
                'status': 'executed'
            }
            
            # Log the action
            self.db.add_defense_action(action_data)
            
            # Here you would implement actual blocking/quarantine logic
            # For now, just log the action
            self.logger.info(f"Executed {action} for threat {threat.get('id')}")
            
        except Exception as e:
            self.logger.error(f"Error executing {action}: {e}")
    
    def send_alert(self, threat):
        """Send alert for high-confidence threats"""
        # This would integrate with email, SMS, or other alerting systems
        alert_message = f"SECURITY ALERT: {threat['description']}"
        self.logger.warning(alert_message)
        
        # Store alert in database
        alert_data = {
            'threat_event_id': threat.get('id'),
            'alert_type': 'security_threat',
            'message': alert_message,
            'severity': threat.get('severity', 'medium')
        }
        
        # You would implement actual alerting here (email, Slack, etc.)
    
    def process_detection_queue(self):
        """Process detection queue in background thread"""
        while True:
            try:
                if self.processing_queue:
                    network_data = self.processing_queue.popleft()
                    self.detect_threats(network_data)
                else:
                    time.sleep(0.1)  # Short sleep when queue is empty
            except Exception as e:
                self.logger.error(f"Error processing detection queue: {e}")
                time.sleep(1)
    
    def add_to_detection_queue(self, network_data):
        """Add network data to detection queue for processing"""
        self.processing_queue.append(network_data)
    
    def get_detection_statistics(self):
        """Get current detection statistics"""
        return {
            **self.detection_stats,
            'active_threats': len(self.active_threats),
            'queue_size': len(self.processing_queue),
            'models_loaded': self.models_loaded,
            'detection_rate': self.calculate_detection_rate()
        }
    
    def calculate_detection_rate(self):
        """Calculate current detection rate"""
        if not self.threat_history:
            return 0.0
        
        # Calculate detections in last hour
        one_hour_ago = datetime.now() - timedelta(hours=1)
        recent_threats = [
            t for t in self.threat_history 
            if t.get('timestamp', datetime.min) > one_hour_ago
        ]
        
        return len(recent_threats)
    
    def get_active_threats(self):
        """Get currently active threats"""
        return list(self.active_threats.values())
    
    def resolve_threat(self, threat_id):
        """Mark threat as resolved"""
        if threat_id in self.active_threats:
            threat = self.active_threats[threat_id]
            threat['status'] = 'resolved'
            threat['resolved_at'] = datetime.now()
            
            # Update in database
            self.db.update_threat_status(threat_id, 'resolved')
            
            # Remove from active threats
            del self.active_threats[threat_id]
            
            return True
        return False

def main():
    """Main function for standalone testing"""
    # Setup logging
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Initialize detection engine
    detector = ThreatDetectionEngine()
    
    # Test with sample network data
    test_data = [
        {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 'tcp',
            'service': 'http',
            'packet_size': 1500,
            'payload_size': 500,
            'duration': 0.5
        },
        {
            'src_ip': '203.0.113.45',
            'dst_ip': '10.0.0.1',
            'src_port': 54321,
            'dst_port': 22,
            'protocol': 'tcp',
            'service': 'ssh',
            'packet_size': 800,
            'payload_size': 200,
            'duration': 2.0
        }
    ]
    
    print("Testing Threat Detection Engine...")
    
    for i, data in enumerate(test_data):
        print(f"\nProcessing connection {i+1}...")
        threats = detector.detect_threats(data)
        
        if threats:
            print(f"Detected {len(threats)} threats:")
            for threat in threats:
                print(f"  - {threat['type']}: {threat['description']} (confidence: {threat.get('confidence', 0):.2f})")
        else:
            print("No threats detected")
    
    # Get statistics
    stats = detector.get_detection_statistics()
    print(f"\nDetection Statistics:")
    print(f"Total detections: {stats['total_detections']}")
    print(f"Active threats: {stats['active_threats']}")
    print(f"Models loaded: {stats['models_loaded']}")

if __name__ == "__main__":
    main()
