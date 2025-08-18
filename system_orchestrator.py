#!/usr/bin/env python3
"""
Cybersecurity Platform System Orchestrator
Coordinates all components and manages the complete system lifecycle
"""

import os
import sys
import time
import logging
import threading
import subprocess
import signal
import json
from datetime import datetime
from pathlib import Path

# Add project root to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from database.local_db import CyberSecurityDB
from ml_engine.attack_models import CyberAttackModels
from network_monitor.packet_capture import NetworkPacketCapture
from detection_engine.threat_detector import ThreatDetectionEngine
from detection_engine.real_time_monitor import RealTimeMonitor

class CyberSecurityOrchestrator:
    def __init__(self, config_file="config/system_config.json"):
        self.logger = logging.getLogger(__name__)
        
        # Load configuration
        self.config = self.load_config(config_file)
        
        # System components
        self.components = {}
        self.component_status = {}
        self.system_health = {
            'overall_status': 'initializing',
            'components': {},
            'start_time': datetime.now(),
            'uptime': 0,
            'errors': [],
            'performance_metrics': {}
        }
        
        # Control flags
        self.is_running = False
        self.shutdown_requested = False
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
        
        self.logger.info("Cybersecurity Platform Orchestrator initialized")
    
    def load_config(self, config_file):
        """Load system configuration"""
        default_config = {
            "database": {
                "path": "database/cybersecurity.db",
                "backup_interval": 3600
            },
            "ml_models": {
                "path": "models",
                "retrain_interval": 86400,
                "confidence_threshold": 0.7
            },
            "network_monitoring": {
                "interface": "eth0",
                "packet_buffer_size": 10000,
                "analysis_interval": 5
            },
            "threat_detection": {
                "auto_response": True,
                "alert_threshold": 0.8,
                "max_concurrent_threats": 100
            },
            "system": {
                "log_level": "INFO",
                "health_check_interval": 30,
                "performance_monitoring": True
            }
        }
        
        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    user_config = json.load(f)
                # Merge with defaults
                default_config.update(user_config)
        except Exception as e:
            self.logger.warning(f"Could not load config file {config_file}: {e}")
        
        return default_config
    
    def initialize_components(self):
        """Initialize all system components"""
        try:
            self.logger.info("Initializing system components...")
            
            # Initialize database
            self.logger.info("Initializing database...")
            self.components['database'] = CyberSecurityDB(self.config['database']['path'])
            self.component_status['database'] = 'online'
            
            # Initialize ML models
            self.logger.info("Initializing ML models...")
            self.components['ml_models'] = CyberAttackModels()
            if os.path.exists(self.config['ml_models']['path']):
                self.components['ml_models'].load_models(self.config['ml_models']['path'])
                self.component_status['ml_models'] = 'online'
            else:
                self.component_status['ml_models'] = 'warning'
                self.logger.warning("ML models not found. Run train_models.py first.")
            
            # Initialize threat detection engine
            self.logger.info("Initializing threat detection engine...")
            self.components['threat_detector'] = ThreatDetectionEngine(
                self.config['database']['path'],
                self.config['ml_models']['path']
            )
            self.component_status['threat_detector'] = 'online'
            
            # Initialize network monitoring (requires root privileges)
            try:
                self.logger.info("Initializing network monitoring...")
                self.components['network_monitor'] = RealTimeMonitor(
                    interface=self.config['network_monitoring']['interface'],
                    db_path=self.config['database']['path']
                )
                self.component_status['network_monitor'] = 'online'
            except Exception as e:
                self.logger.error(f"Network monitoring initialization failed: {e}")
                self.component_status['network_monitor'] = 'error'
            
            # Update system health
            self.update_system_health()
            
            self.logger.info("All components initialized successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"Component initialization failed: {e}")
            return False
    
    def start_system(self):
        """Start the complete cybersecurity system"""
        if self.is_running:
            self.logger.warning("System is already running")
            return
        
        self.logger.info("Starting Cybersecurity Platform...")
        
        # Initialize components
        if not self.initialize_components():
            self.logger.error("Failed to initialize components")
            return False
        
        self.is_running = True
        self.system_health['overall_status'] = 'running'
        
        # Start network monitoring if available
        if 'network_monitor' in self.components and self.component_status['network_monitor'] == 'online':
            try:
                self.components['network_monitor'].start_monitoring()
                self.logger.info("Network monitoring started")
            except Exception as e:
                self.logger.error(f"Failed to start network monitoring: {e}")
                self.component_status['network_monitor'] = 'error'
        
        # Start health monitoring thread
        self.health_thread = threading.Thread(target=self.health_monitoring_loop, daemon=True)
        self.health_thread.start()
        
        # Start performance monitoring thread
        if self.config['system']['performance_monitoring']:
            self.perf_thread = threading.Thread(target=self.performance_monitoring_loop, daemon=True)
            self.perf_thread.start()
        
        self.logger.info("Cybersecurity Platform started successfully")
        return True
    
    def stop_system(self):
        """Stop the complete cybersecurity system"""
        if not self.is_running:
            return
        
        self.logger.info("Stopping Cybersecurity Platform...")
        self.shutdown_requested = True
        self.is_running = False
        
        # Stop network monitoring
        if 'network_monitor' in self.components:
            try:
                self.components['network_monitor'].stop_monitoring()
                self.logger.info("Network monitoring stopped")
            except Exception as e:
                self.logger.error(f"Error stopping network monitoring: {e}")
        
        # Update system status
        self.system_health['overall_status'] = 'stopped'
        
        self.logger.info("Cybersecurity Platform stopped")
    
    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        self.logger.info(f"Received signal {signum}, initiating shutdown...")
        self.stop_system()
        sys.exit(0)
    
    def health_monitoring_loop(self):
        """Continuous health monitoring"""
        while self.is_running and not self.shutdown_requested:
            try:
                self.update_system_health()
                time.sleep(self.config['system']['health_check_interval'])
            except Exception as e:
                self.logger.error(f"Health monitoring error: {e}")
                time.sleep(30)
    
    def performance_monitoring_loop(self):
        """Continuous performance monitoring"""
        while self.is_running and not self.shutdown_requested:
            try:
                self.update_performance_metrics()
                time.sleep(60)  # Update every minute
            except Exception as e:
                self.logger.error(f"Performance monitoring error: {e}")
                time.sleep(60)
    
    def update_system_health(self):
        """Update system health status"""
        try:
            # Check component health
            for component_name, component in self.components.items():
                try:
                    if hasattr(component, 'get_status'):
                        status = component.get_status()
                        self.component_status[component_name] = status
                    elif hasattr(component, 'is_running'):
                        self.component_status[component_name] = 'online' if component.is_running else 'offline'
                    else:
                        self.component_status[component_name] = 'online'
                except Exception as e:
                    self.component_status[component_name] = 'error'
                    self.system_health['errors'].append({
                        'component': component_name,
                        'error': str(e),
                        'timestamp': datetime.now().isoformat()
                    })
            
            # Update overall status
            error_count = sum(1 for status in self.component_status.values() if status == 'error')
            warning_count = sum(1 for status in self.component_status.values() if status == 'warning')
            
            if error_count > 0:
                self.system_health['overall_status'] = 'degraded'
            elif warning_count > 0:
                self.system_health['overall_status'] = 'warning'
            else:
                self.system_health['overall_status'] = 'healthy'
            
            # Update uptime
            self.system_health['uptime'] = (datetime.now() - self.system_health['start_time']).total_seconds()
            
            # Update component status
            self.system_health['components'] = self.component_status.copy()
            
        except Exception as e:
            self.logger.error(f"Error updating system health: {e}")
    
    def update_performance_metrics(self):
        """Update performance metrics"""
        try:
            import psutil
            
            # System metrics
            self.system_health['performance_metrics'] = {
                'cpu_percent': psutil.cpu_percent(interval=1),
                'memory_percent': psutil.virtual_memory().percent,
                'disk_percent': psutil.disk_usage('/').percent,
                'network_io': psutil.net_io_counters()._asdict(),
                'timestamp': datetime.now().isoformat()
            }
            
            # Component-specific metrics
            if 'threat_detector' in self.components:
                detector_stats = self.components['threat_detector'].get_detection_statistics()
                self.system_health['performance_metrics']['threat_detection'] = detector_stats
            
        except ImportError:
            self.logger.warning("psutil not available for performance monitoring")
        except Exception as e:
            self.logger.error(f"Error updating performance metrics: {e}")
    
    def get_system_status(self):
        """Get current system status"""
        return {
            'status': self.system_health['overall_status'],
            'uptime': self.system_health['uptime'],
            'components': self.component_status,
            'is_running': self.is_running,
            'performance': self.system_health.get('performance_metrics', {}),
            'error_count': len(self.system_health['errors'])
        }
    
    def run_system_test(self):
        """Run comprehensive system test"""
        self.logger.info("Running system integration test...")
        
        test_results = {
            'database_test': self.test_database(),
            'ml_models_test': self.test_ml_models(),
            'threat_detection_test': self.test_threat_detection(),
            'api_endpoints_test': self.test_api_endpoints(),
            'overall_status': 'unknown'
        }
        
        # Determine overall test status
        passed_tests = sum(1 for result in test_results.values() if result == 'passed')
        total_tests = len(test_results) - 1  # Exclude overall_status
        
        if passed_tests == total_tests:
            test_results['overall_status'] = 'passed'
        elif passed_tests > total_tests / 2:
            test_results['overall_status'] = 'partial'
        else:
            test_results['overall_status'] = 'failed'
        
        self.logger.info(f"System test completed: {test_results['overall_status']}")
        return test_results
    
    def test_database(self):
        """Test database functionality"""
        try:
            if 'database' not in self.components:
                return 'failed'
            
            db = self.components['database']
            
            # Test threat event insertion
            test_threat = {
                'threat_type': 'test',
                'severity': 'low',
                'source_ip': '127.0.0.1',
                'description': 'System test threat',
                'confidence_score': 0.5
            }
            
            threat_id = db.add_threat_event(test_threat)
            if not threat_id:
                return 'failed'
            
            # Test threat retrieval
            threats = db.get_threat_events(limit=1)
            if not threats:
                return 'failed'
            
            self.logger.info("Database test passed")
            return 'passed'
            
        except Exception as e:
            self.logger.error(f"Database test failed: {e}")
            return 'failed'
    
    def test_ml_models(self):
        """Test ML models functionality"""
        try:
            if 'ml_models' not in self.components:
                return 'failed'
            
            ml_models = self.components['ml_models']
            
            # Test model loading status
            if not ml_models.models:
                return 'failed'
            
            # Test prediction (with dummy data)
            import numpy as np
            test_data = np.random.rand(1, 10)  # Dummy feature vector
            
            for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
                if attack_type in ml_models.models:
                    try:
                        prediction, confidence = ml_models.predict_attack(test_data, attack_type)
                        if prediction is None:
                            return 'failed'
                    except Exception as e:
                        self.logger.error(f"ML model test failed for {attack_type}: {e}")
                        return 'failed'
            
            self.logger.info("ML models test passed")
            return 'passed'
            
        except Exception as e:
            self.logger.error(f"ML models test failed: {e}")
            return 'failed'
    
    def test_threat_detection(self):
        """Test threat detection functionality"""
        try:
            if 'threat_detector' not in self.components:
                return 'failed'
            
            detector = self.components['threat_detector']
            
            # Test with sample network data
            test_network_data = {
                'src_ip': '192.168.1.100',
                'dst_ip': '10.0.0.1',
                'src_port': 12345,
                'dst_port': 80,
                'protocol': 'tcp',
                'packet_size': 1500,
                'duration': 0.5
            }
            
            threats = detector.detect_threats(test_network_data)
            # Should return a list (even if empty)
            if not isinstance(threats, list):
                return 'failed'
            
            self.logger.info("Threat detection test passed")
            return 'passed'
            
        except Exception as e:
            self.logger.error(f"Threat detection test failed: {e}")
            return 'failed'
    
    def test_api_endpoints(self):
        """Test API endpoints"""
        try:
            import requests
            
            base_url = "http://localhost:3000/api"
            
            # Test threats endpoint
            response = requests.get(f"{base_url}/threats", timeout=5)
            if response.status_code != 200:
                return 'failed'
            
            # Test system status endpoint
            response = requests.get(f"{base_url}/system-status", timeout=5)
            if response.status_code != 200:
                return 'failed'
            
            self.logger.info("API endpoints test passed")
            return 'passed'
            
        except Exception as e:
            self.logger.error(f"API endpoints test failed: {e}")
            return 'failed'

def main():
    """Main function"""
    # Setup logging
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler('logs/system_orchestrator.log'),
            logging.StreamHandler()
        ]
    )
    
    logger = logging.getLogger(__name__)
    
    # Create logs directory
    os.makedirs('logs', exist_ok=True)
    
    # Initialize orchestrator
    orchestrator = CyberSecurityOrchestrator()
    
    try:
        # Start the system
        if orchestrator.start_system():
            logger.info("System started successfully")
            
            # Run system test
            test_results = orchestrator.run_system_test()
            logger.info(f"System test results: {test_results}")
            
            # Keep the system running
            while orchestrator.is_running:
                time.sleep(10)
                status = orchestrator.get_system_status()
                if status['status'] != 'healthy':
                    logger.warning(f"System status: {status['status']}")
        else:
            logger.error("Failed to start system")
            
    except KeyboardInterrupt:
        logger.info("Received interrupt signal")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
    finally:
        orchestrator.stop_system()
        logger.info("System shutdown complete")

if __name__ == "__main__":
    main()
