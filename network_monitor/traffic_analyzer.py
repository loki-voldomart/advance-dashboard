#!/usr/bin/env python3
"""
Advanced Network Traffic Analysis
Provides deeper analysis of network patterns and behaviors
"""

import numpy as np
import pandas as pd
from collections import defaultdict, deque
import time
import json
import logging
from datetime import datetime, timedelta
import threading
import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.local_db import CyberSecurityDB

class NetworkTrafficAnalyzer:
    def __init__(self, db_path="database/cybersecurity.db"):
        self.db = CyberSecurityDB(db_path)
        self.logger = logging.getLogger(__name__)
        
        # Traffic analysis windows
        self.traffic_windows = {
            'short': deque(maxlen=100),    # Last 100 connections
            'medium': deque(maxlen=1000),  # Last 1000 connections
            'long': deque(maxlen=10000)    # Last 10000 connections
        }
        
        # Behavioral baselines
        self.baselines = {
            'normal_packet_rate': 50,      # packets/second
            'normal_bandwidth': 1024*1024, # bytes/second
            'normal_connection_duration': 30, # seconds
            'normal_ports_per_host': 5     # unique ports per host
        }
        
        # Anomaly detection thresholds
        self.thresholds = {
            'dos_packet_rate': 200,        # packets/second
            'dos_bandwidth': 10*1024*1024, # 10MB/second
            'port_scan_ports': 20,         # unique ports
            'port_scan_time': 60,          # seconds
            'malware_payload_size': 50000, # bytes
            'suspicious_port_range': range(1024, 65535)
        }
        
        # Real-time metrics
        self.metrics = {
            'current_connections': 0,
            'packets_per_second': 0,
            'bytes_per_second': 0,
            'unique_sources': set(),
            'unique_destinations': set(),
            'protocol_distribution': defaultdict(int),
            'service_distribution': defaultdict(int),
            'threat_score': 0.0
        }
        
        # Start analysis thread
        self.analysis_thread = threading.Thread(target=self.continuous_analysis, daemon=True)
        self.analysis_thread.start()
    
    def add_connection(self, connection_data):
        """Add new connection data for analysis"""
        timestamp = datetime.now()
        
        # Enhanced connection data
        enhanced_data = {
            **connection_data,
            'timestamp': timestamp,
            'analysis_timestamp': time.time()
        }
        
        # Add to all windows
        for window in self.traffic_windows.values():
            window.append(enhanced_data)
        
        # Update real-time metrics
        self.update_metrics(enhanced_data)
        
        # Perform immediate threat analysis
        threats = self.analyze_connection_threats(enhanced_data)
        
        return threats
    
    def update_metrics(self, connection_data):
        """Update real-time network metrics"""
        # Update connection count
        self.metrics['current_connections'] += 1
        
        # Update unique sources and destinations
        if connection_data.get('src_ip'):
            self.metrics['unique_sources'].add(connection_data['src_ip'])
        if connection_data.get('dst_ip'):
            self.metrics['unique_destinations'].add(connection_data['dst_ip'])
        
        # Update protocol distribution
        protocol = connection_data.get('protocol', 'unknown')
        self.metrics['protocol_distribution'][protocol] += 1
        
        # Update service distribution
        service = connection_data.get('service', 'unknown')
        self.metrics['service_distribution'][service] += 1
    
    def analyze_connection_threats(self, connection_data):
        """Analyze individual connection for threats"""
        threats = []
        
        # DoS Analysis
        dos_threat = self.analyze_dos_patterns(connection_data)
        if dos_threat:
            threats.append(dos_threat)
        
        # Port Scan Analysis
        port_scan_threat = self.analyze_port_scan_patterns(connection_data)
        if port_scan_threat:
            threats.append(port_scan_threat)
        
        # Malware Analysis
        malware_threat = self.analyze_malware_patterns(connection_data)
        if malware_threat:
            threats.append(malware_threat)
        
        # Phishing Analysis
        phishing_threat = self.analyze_phishing_patterns(connection_data)
        if phishing_threat:
            threats.append(phishing_threat)
        
        return threats
    
    def analyze_dos_patterns(self, connection_data):
        """Analyze for DoS attack patterns"""
        src_ip = connection_data.get('src_ip')
        if not src_ip:
            return None
        
        # Analyze recent connections from same source
        recent_connections = [
            conn for conn in self.traffic_windows['short']
            if conn.get('src_ip') == src_ip and
            time.time() - conn.get('analysis_timestamp', 0) <= 60  # Last 60 seconds
        ]
        
        if len(recent_connections) < 10:
            return None
        
        # Calculate metrics
        total_packets = sum(conn.get('packet_count', 1) for conn in recent_connections)
        total_bytes = sum(conn.get('packet_size', 0) for conn in recent_connections)
        time_span = max(1, time.time() - min(conn.get('analysis_timestamp', time.time()) for conn in recent_connections))
        
        packet_rate = total_packets / time_span
        byte_rate = total_bytes / time_span
        
        # DoS detection criteria
        if packet_rate > self.thresholds['dos_packet_rate'] or byte_rate > self.thresholds['dos_bandwidth']:
            confidence = min(0.95, (packet_rate / self.thresholds['dos_packet_rate']) * 0.5 + 
                           (byte_rate / self.thresholds['dos_bandwidth']) * 0.5)
            
            return {
                'type': 'dos',
                'severity': 'critical' if confidence > 0.8 else 'high',
                'confidence': confidence,
                'source_ip': src_ip,
                'target_ip': connection_data.get('dst_ip'),
                'description': f"DoS attack detected: {packet_rate:.1f} packets/sec, {byte_rate/1024:.1f} KB/sec",
                'metrics': {
                    'packet_rate': packet_rate,
                    'byte_rate': byte_rate,
                    'connection_count': len(recent_connections)
                }
            }
        
        return None
    
    def analyze_port_scan_patterns(self, connection_data):
        """Analyze for port scanning patterns"""
        src_ip = connection_data.get('src_ip')
        dst_ip = connection_data.get('dst_ip')
        
        if not all([src_ip, dst_ip]):
            return None
        
        # Analyze port access patterns
        recent_connections = [
            conn for conn in self.traffic_windows['medium']
            if conn.get('src_ip') == src_ip and conn.get('dst_ip') == dst_ip and
            time.time() - conn.get('analysis_timestamp', 0) <= self.thresholds['port_scan_time']
        ]
        
        if len(recent_connections) < 5:
            return None
        
        # Extract unique ports
        unique_ports = set()
        for conn in recent_connections:
            port = conn.get('dst_port')
            if port:
                unique_ports.add(port)
        
        # Port scan detection criteria
        if len(unique_ports) >= self.thresholds['port_scan_ports']:
            # Check for sequential scanning
            sorted_ports = sorted(unique_ports)
            sequential_count = 0
            for i in range(1, len(sorted_ports)):
                if sorted_ports[i] - sorted_ports[i-1] <= 5:
                    sequential_count += 1
            
            is_sequential = sequential_count > len(sorted_ports) * 0.3
            
            confidence = min(0.95, len(unique_ports) / 100.0)
            if is_sequential:
                confidence = min(0.95, confidence + 0.2)
            
            return {
                'type': 'port_scan',
                'severity': 'high' if is_sequential else 'medium',
                'confidence': confidence,
                'source_ip': src_ip,
                'target_ip': dst_ip,
                'description': f"Port scan detected: {len(unique_ports)} ports scanned" + 
                             (" (sequential)" if is_sequential else ""),
                'metrics': {
                    'unique_ports': len(unique_ports),
                    'is_sequential': is_sequential,
                    'time_span': self.thresholds['port_scan_time'],
                    'ports': list(sorted_ports)[:20]  # First 20 ports
                }
            }
        
        return None
    
    def analyze_malware_patterns(self, connection_data):
        """Analyze for malware patterns"""
        payload_size = connection_data.get('payload_size', 0)
        dst_port = connection_data.get('dst_port')
        src_ip = connection_data.get('src_ip')
        
        suspicious_indicators = []
        confidence = 0.0
        
        # Large payload analysis
        if payload_size > self.thresholds['malware_payload_size']:
            suspicious_indicators.append("Large payload")
            confidence += 0.3
        
        # Suspicious port analysis
        if dst_port and dst_port in [4444, 5555, 6666, 7777, 8888, 9999, 31337]:
            suspicious_indicators.append("Backdoor port")
            confidence += 0.4
        
        # High port usage
        if dst_port and dst_port in self.thresholds['suspicious_port_range']:
            suspicious_indicators.append("High port number")
            confidence += 0.1
        
        # Unusual protocol patterns
        protocol = connection_data.get('protocol')
        service = connection_data.get('service')
        if protocol == 'tcp' and service == 'unknown' and dst_port:
            if dst_port not in [80, 443, 22, 21, 25, 53]:  # Common ports
                suspicious_indicators.append("Unknown service on TCP")
                confidence += 0.2
        
        # Binary data patterns (simplified)
        flags = connection_data.get('flags')
        if flags and 'P' in str(flags) and payload_size > 1000:
            suspicious_indicators.append("Binary data transfer")
            confidence += 0.2
        
        if confidence >= 0.5:
            return {
                'type': 'malware',
                'severity': 'critical' if confidence > 0.8 else 'high',
                'confidence': min(0.95, confidence),
                'source_ip': src_ip,
                'target_ip': connection_data.get('dst_ip'),
                'port': dst_port,
                'description': f"Malware activity detected: {', '.join(suspicious_indicators)}",
                'metrics': {
                    'payload_size': payload_size,
                    'suspicious_indicators': suspicious_indicators,
                    'port': dst_port
                }
            }
        
        return None
    
    def analyze_phishing_patterns(self, connection_data):
        """Analyze for phishing patterns"""
        service = connection_data.get('service')
        dst_port = connection_data.get('dst_port')
        src_ip = connection_data.get('src_ip')
        
        # Focus on HTTP/HTTPS traffic
        if service not in ['http', 'https'] and dst_port not in [80, 443, 8080, 8443]:
            return None
        
        suspicious_indicators = []
        confidence = 0.0
        
        # Suspicious domain patterns (simplified - would need DNS resolution)
        # This is a basic implementation - real phishing detection would analyze URLs
        
        # Multiple HTTP connections to different IPs (potential redirect chains)
        recent_http_connections = [
            conn for conn in self.traffic_windows['short']
            if conn.get('service') in ['http', 'https'] and
            time.time() - conn.get('analysis_timestamp', 0) <= 300  # Last 5 minutes
        ]
        
        unique_destinations = set(conn.get('dst_ip') for conn in recent_http_connections if conn.get('dst_ip'))
        
        if len(unique_destinations) > 10:
            suspicious_indicators.append("Multiple HTTP destinations")
            confidence += 0.3
        
        # Unusual HTTP patterns
        if dst_port in [8080, 8443, 8000, 3000]:  # Non-standard HTTP ports
            suspicious_indicators.append("Non-standard HTTP port")
            confidence += 0.2
        
        # High frequency HTTP requests
        http_count = len([conn for conn in recent_http_connections if conn.get('src_ip') == src_ip])
        if http_count > 50:
            suspicious_indicators.append("High frequency HTTP requests")
            confidence += 0.3
        
        if confidence >= 0.4:
            return {
                'type': 'phishing',
                'severity': 'medium',
                'confidence': min(0.85, confidence),
                'source_ip': src_ip,
                'target_ip': connection_data.get('dst_ip'),
                'port': dst_port,
                'description': f"Phishing activity detected: {', '.join(suspicious_indicators)}",
                'metrics': {
                    'http_destinations': len(unique_destinations),
                    'http_request_count': http_count,
                    'suspicious_indicators': suspicious_indicators
                }
            }
        
        return None
    
    def calculate_threat_score(self):
        """Calculate overall network threat score"""
        if not self.traffic_windows['short']:
            return 0.0
        
        recent_time = time.time() - 300  # Last 5 minutes
        recent_connections = [
            conn for conn in self.traffic_windows['short']
            if conn.get('analysis_timestamp', 0) > recent_time
        ]
        
        if not recent_connections:
            return 0.0
        
        # Calculate various risk factors
        risk_factors = []
        
        # Connection rate risk
        connection_rate = len(recent_connections) / 300  # connections per second
        if connection_rate > 1:
            risk_factors.append(min(0.3, connection_rate / 10))
        
        # Unique source diversity risk
        unique_sources = len(set(conn.get('src_ip') for conn in recent_connections if conn.get('src_ip')))
        if unique_sources > 20:
            risk_factors.append(min(0.2, unique_sources / 100))
        
        # Protocol diversity risk
        protocols = set(conn.get('protocol') for conn in recent_connections if conn.get('protocol'))
        if len(protocols) > 3:
            risk_factors.append(0.1)
        
        # High port usage risk
        high_ports = [conn for conn in recent_connections if conn.get('dst_port', 0) > 1024]
        if len(high_ports) > len(recent_connections) * 0.5:
            risk_factors.append(0.2)
        
        # Calculate final threat score
        base_score = sum(risk_factors)
        threat_score = min(1.0, base_score)
        
        self.metrics['threat_score'] = threat_score
        return threat_score
    
    def continuous_analysis(self):
        """Continuous background analysis"""
        while True:
            try:
                # Update threat score
                self.calculate_threat_score()
                
                # Clean old data every hour
                if int(time.time()) % 3600 == 0:
                    self.cleanup_old_metrics()
                
                # Sleep for 10 seconds
                time.sleep(10)
                
            except Exception as e:
                self.logger.error(f"Error in continuous analysis: {e}")
                time.sleep(30)
    
    def cleanup_old_metrics(self):
        """Clean up old metrics data"""
        # Reset unique source/destination sets periodically
        if len(self.metrics['unique_sources']) > 10000:
            self.metrics['unique_sources'] = set(list(self.metrics['unique_sources'])[-5000:])
        
        if len(self.metrics['unique_destinations']) > 10000:
            self.metrics['unique_destinations'] = set(list(self.metrics['unique_destinations'])[-5000:])
    
    def get_network_statistics(self):
        """Get comprehensive network statistics"""
        return {
            'current_connections': self.metrics['current_connections'],
            'unique_sources': len(self.metrics['unique_sources']),
            'unique_destinations': len(self.metrics['unique_destinations']),
            'protocol_distribution': dict(self.metrics['protocol_distribution']),
            'service_distribution': dict(self.metrics['service_distribution']),
            'threat_score': self.metrics['threat_score'],
            'window_sizes': {
                'short': len(self.traffic_windows['short']),
                'medium': len(self.traffic_windows['medium']),
                'long': len(self.traffic_windows['long'])
            }
        }
    
    def get_threat_summary(self, hours=24):
        """Get threat summary for specified time period"""
        # This would query the database for threat events
        # Implementation depends on database schema
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        # Placeholder implementation
        return {
            'total_threats': 0,
            'dos_attacks': 0,
            'port_scans': 0,
            'malware_detections': 0,
            'phishing_attempts': 0,
            'time_period': f"{hours} hours"
        }

def main():
    """Main function for standalone testing"""
    analyzer = NetworkTrafficAnalyzer()
    
    # Simulate some network connections for testing
    test_connections = [
        {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 'tcp',
            'service': 'http',
            'packet_size': 1500,
            'payload_size': 500
        },
        {
            'src_ip': '203.0.113.45',
            'dst_ip': '10.0.0.1',
            'src_port': 54321,
            'dst_port': 22,
            'protocol': 'tcp',
            'service': 'ssh',
            'packet_size': 800,
            'payload_size': 200
        }
    ]
    
    print("Testing network traffic analyzer...")
    
    for i, conn in enumerate(test_connections):
        threats = analyzer.add_connection(conn)
        print(f"Connection {i+1}: {len(threats)} threats detected")
        for threat in threats:
            print(f"  - {threat['type']}: {threat['description']}")
    
    # Get statistics
    stats = analyzer.get_network_statistics()
    print(f"\nNetwork Statistics:")
    print(f"Current connections: {stats['current_connections']}")
    print(f"Unique sources: {stats['unique_sources']}")
    print(f"Threat score: {stats['threat_score']:.2f}")

if __name__ == "__main__":
    main()
