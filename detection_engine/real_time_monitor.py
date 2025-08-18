#!/usr/bin/env python3
"""
Real-time Network Monitoring and Threat Detection
Continuously monitors network traffic and detects threats
"""

import time
import threading
import logging
import signal
import sys
import os
from datetime import datetime

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection_engine.threat_detector import ThreatDetectionEngine
from network_monitor.packet_capture import NetworkPacketCapture

class RealTimeMonitor:
    def __init__(self, interface='eth0', db_path="database/cybersecurity.db"):
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.threat_detector = ThreatDetectionEngine(db_path)
        self.packet_capture = NetworkPacketCapture(interface)
        
        # Monitoring state
        self.is_running = False
        self.monitor_thread = None
        
        # Statistics
        self.stats = {
            'packets_processed': 0,
            'threats_detected': 0,
            'start_time': None,
            'last_activity': None
        }
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        self.logger.info("Real-time Monitor initialized")
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.logger.info(f"Received signal {signum}, shutting down...")
        self.stop_monitoring()
        sys.exit(0)
    
    def start_monitoring(self):
        """Start real-time monitoring"""
        if self.is_running:
            self.logger.warning("Monitoring already running")
            return
        
        self.is_running = True
        self.stats['start_time'] = datetime.now()
        
        # Start packet capture
        self.packet_capture.start_capture(self.process_packet)
        
        # Start monitoring thread
        self.monitor_thread = threading.Thread(target=self.monitoring_loop, daemon=True)
        self.monitor_thread.start()
        
        self.logger.info("Real-time monitoring started")
    
    def stop_monitoring(self):
        """Stop real-time monitoring"""
        if not self.is_running:
            return
        
        self.is_running = False
        
        # Stop packet capture
        self.packet_capture.stop_capture()
        
        # Wait for monitoring thread to finish
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=5)
        
        self.logger.info("Real-time monitoring stopped")
    
    def process_packet(self, packet_data):
        """Process captured packet"""
        try:
            # Update statistics
            self.stats['packets_processed'] += 1
            self.stats['last_activity'] = datetime.now()
            
            # Add to threat detection queue
            self.threat_detector.add_to_detection_queue(packet_data)
            
        except Exception as e:
            self.logger.error(f"Error processing packet: {e}")
    
    def monitoring_loop(self):
        """Main monitoring loop"""
        while self.is_running:
            try:
                # Get current statistics
                detection_stats = self.threat_detector.get_detection_statistics()
                self.stats['threats_detected'] = detection_stats['total_detections']
                
                # Log periodic status
                if self.stats['packets_processed'] % 1000 == 0 and self.stats['packets_processed'] > 0:
                    self.log_status()
                
                # Sleep for a short interval
                time.sleep(1)
                
            except Exception as e:
                self.logger.error(f"Error in monitoring loop: {e}")
                time.sleep(5)
    
    def log_status(self):
        """Log current monitoring status"""
        uptime = datetime.now() - self.stats['start_time'] if self.stats['start_time'] else None
        
        self.logger.info(
            f"Status - Packets: {self.stats['packets_processed']}, "
            f"Threats: {self.stats['threats_detected']}, "
            f"Uptime: {uptime}"
        )
    
    def get_monitoring_status(self):
        """Get current monitoring status"""
        detection_stats = self.threat_detector.get_detection_statistics()
        
        return {
            'is_running': self.is_running,
            'packets_processed': self.stats['packets_processed'],
            'threats_detected': detection_stats['total_detections'],
            'active_threats': detection_stats['active_threats'],
            'detection_rate': detection_stats['detection_rate'],
            'uptime': str(datetime.now() - self.stats['start_time']) if self.stats['start_time'] else None,
            'last_activity': self.stats['last_activity']
        }
    
    def get_recent_threats(self, limit=10):
        """Get recent threats"""
        return self.threat_detector.get_active_threats()[:limit]

def main():
    """Main function"""
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    logger = logging.getLogger(__name__)
    
    # Check if running as root (required for packet capture)
    if os.geteuid() != 0:
        logger.error("This script must be run as root for packet capture")
        sys.exit(1)
    
    # Initialize and start monitor
    monitor = RealTimeMonitor()
    
    try:
        logger.info("Starting real-time cybersecurity monitoring...")
        monitor.start_monitoring()
        
        # Keep the main thread alive
        while True:
            time.sleep(10)
            status = monitor.get_monitoring_status()
            
            if status['packets_processed'] % 100 == 0 and status['packets_processed'] > 0:
                logger.info(f"Processed {status['packets_processed']} packets, detected {status['threats_detected']} threats")
    
    except KeyboardInterrupt:
        logger.info("Received interrupt signal")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
    finally:
        monitor.stop_monitoring()
        logger.info("Monitoring stopped")

if __name__ == "__main__":
    main()
