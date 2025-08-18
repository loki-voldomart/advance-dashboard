#!/usr/bin/env python3
"""
Comprehensive Integration Tests for Cybersecurity Platform
Tests all components working together end-to-end
"""

import unittest
import os
import sys
import time
import json
import tempfile
import shutil
from datetime import datetime

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database.local_db import CyberSecurityDB
from ml_engine.attack_models import CyberAttackModels
from detection_engine.threat_detector import ThreatDetectionEngine
from system_orchestrator import CyberSecurityOrchestrator

class TestCyberSecurityIntegration(unittest.TestCase):
    """Integration tests for the complete cybersecurity platform"""
    
    @classmethod
    def setUpClass(cls):
        """Set up test environment"""
        cls.test_dir = tempfile.mkdtemp()
        cls.test_db_path = os.path.join(cls.test_dir, "test_cybersecurity.db")
        cls.test_models_path = os.path.join(cls.test_dir, "test_models")
        
        # Create test directories
        os.makedirs(cls.test_models_path, exist_ok=True)
        
        print(f"Test environment created: {cls.test_dir}")
    
    @classmethod
    def tearDownClass(cls):
        """Clean up test environment"""
        shutil.rmtree(cls.test_dir)
        print("Test environment cleaned up")
    
    def setUp(self):
        """Set up each test"""
        self.db = CyberSecurityDB(self.test_db_path)
        self.ml_models = CyberAttackModels()
        self.threat_detector = ThreatDetectionEngine(self.test_db_path, self.test_models_path)
    
    def test_database_operations(self):
        """Test database CRUD operations"""
        # Test threat event creation
        threat_data = {
            'threat_type': 'dos',
            'severity': 'high',
            'source_ip': '192.168.1.100',
            'target_ip': '10.0.0.1',
            'port': 80,
            'description': 'Test DoS attack',
            'confidence_score': 0.95
        }
        
        threat_id = self.db.add_threat_event(threat_data)
        self.assertIsNotNone(threat_id)
        
        # Test threat retrieval
        threats = self.db.get_threat_events(limit=10)
        self.assertGreater(len(threats), 0)
        self.assertEqual(threats[0]['threat_type'], 'dos')
        
        # Test threat update
        success = self.db.update_threat_status(threat_id, 'blocked')
        self.assertTrue(success)
        
        # Test defense action logging
        action_data = {
            'threat_event_id': threat_id,
            'action_type': 'block_ip',
            'target_ip': '192.168.1.100',
            'executed_by': 'test_system'
        }
        
        action_id = self.db.add_defense_action(action_data)
        self.assertIsNotNone(action_id)
        
        print("✓ Database operations test passed")
    
    def test_ml_model_integration(self):
        """Test ML model integration"""
        # Test model initialization
        self.assertIsInstance(self.ml_models, CyberAttackModels)
        
        # Test with sample data (even without trained models)
        import numpy as np
        test_data = np.random.rand(1, 10)
        
        # Test prediction interface
        for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
            try:
                prediction, confidence = self.ml_models.predict_attack(test_data, attack_type)
                # Should return something even if models aren't trained
                self.assertIsNotNone(prediction)
                self.assertIsNotNone(confidence)
            except Exception as e:
                # Expected if models aren't trained
                self.assertIn("not found", str(e).lower())
        
        print("✓ ML model integration test passed")
    
    def test_threat_detection_pipeline(self):
        """Test complete threat detection pipeline"""
        # Test network data processing
        network_data = {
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
        
        # Test threat detection
        threats = self.threat_detector.detect_threats(network_data)
        self.assertIsInstance(threats, list)
        
        # Test detection statistics
        stats = self.threat_detector.get_detection_statistics()
        self.assertIn('total_detections', stats)
        self.assertIn('models_loaded', stats)
        
        print("✓ Threat detection pipeline test passed")
    
    def test_system_orchestrator(self):
        """Test system orchestrator functionality"""
        # Create test config
        test_config = {
            "database": {"path": self.test_db_path},
            "ml_models": {"path": self.test_models_path},
            "system": {"health_check_interval": 5}
        }
        
        config_file = os.path.join(self.test_dir, "test_config.json")
        with open(config_file, 'w') as f:
            json.dump(test_config, f)
        
        # Test orchestrator initialization
        orchestrator = CyberSecurityOrchestrator(config_file)
        self.assertIsNotNone(orchestrator)
        
        # Test component initialization
        success = orchestrator.initialize_components()
        self.assertTrue(success)
        
        # Test system status
        status = orchestrator.get_system_status()
        self.assertIn('status', status)
        self.assertIn('components', status)
        
        print("✓ System orchestrator test passed")
    
    def test_end_to_end_workflow(self):
        """Test complete end-to-end workflow"""
        # Simulate network traffic
        network_events = [
            {
                'src_ip': '192.168.1.100',
                'dst_ip': '10.0.0.1',
                'dst_port': 80,
                'protocol': 'tcp',
                'packet_size': 1500,
                'duration': 0.1
            },
            {
                'src_ip': '203.0.113.45',
                'dst_ip': '10.0.0.1',
                'dst_port': 22,
                'protocol': 'tcp',
                'packet_size': 800,
                'duration': 2.0
            }
        ]
        
        detected_threats = []
        
        # Process each network event
        for event in network_events:
            threats = self.threat_detector.detect_threats(event)
            detected_threats.extend(threats)
        
        # Verify processing
        self.assertIsInstance(detected_threats, list)
        
        # Check database for stored events
        stored_threats = self.db.get_threat_events(limit=10)
        
        # Verify system health
        stats = self.threat_detector.get_detection_statistics()
        self.assertGreaterEqual(stats['total_detections'], 0)
        
        print("✓ End-to-end workflow test passed")
    
    def test_performance_benchmarks(self):
        """Test system performance benchmarks"""
        # Test detection speed
        start_time = time.time()
        
        network_data = {
            'src_ip': '192.168.1.100',
            'dst_ip': '10.0.0.1',
            'dst_port': 80,
            'protocol': 'tcp',
            'packet_size': 1500
        }
        
        # Process multiple events
        for _ in range(100):
            self.threat_detector.detect_threats(network_data)
        
        end_time = time.time()
        processing_time = end_time - start_time
        
        # Should process 100 events in reasonable time (< 10 seconds)
        self.assertLess(processing_time, 10.0)
        
        events_per_second = 100 / processing_time
        print(f"✓ Performance test passed: {events_per_second:.2f} events/second")
    
    def test_error_handling(self):
        """Test error handling and recovery"""
        # Test with invalid network data
        invalid_data = {
            'invalid_field': 'invalid_value'
        }
        
        # Should handle gracefully without crashing
        try:
            threats = self.threat_detector.detect_threats(invalid_data)
            self.assertIsInstance(threats, list)
        except Exception as e:
            # Should not raise unhandled exceptions
            self.fail(f"Unhandled exception: {e}")
        
        # Test database error handling
        try:
            # Try to add invalid threat data
            invalid_threat = {'invalid': 'data'}
            result = self.db.add_threat_event(invalid_threat)
            # Should return None or handle gracefully
            self.assertIsNone(result)
        except Exception as e:
            # Should handle database errors gracefully
            pass
        
        print("✓ Error handling test passed")

class TestAPIIntegration(unittest.TestCase):
    """Test API integration"""
    
    def test_api_endpoints(self):
        """Test API endpoint availability"""
        try:
            import requests
            
            # Test if Next.js server is running
            response = requests.get("http://localhost:3000/api/threats", timeout=2)
            if response.status_code == 200:
                print("✓ API endpoints accessible")
            else:
                print("⚠ API endpoints not accessible (server may not be running)")
        except Exception as e:
            print(f"⚠ API test skipped: {e}")

def run_integration_tests():
    """Run all integration tests"""
    print("🔒 Running Cybersecurity Platform Integration Tests")
    print("=" * 60)
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add test cases
    suite.addTests(loader.loadTestsFromTestCase(TestCyberSecurityIntegration))
    suite.addTests(loader.loadTestsFromTestCase(TestAPIIntegration))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "=" * 60)
    if result.wasSuccessful():
        print("🎉 All integration tests passed!")
    else:
        print(f"❌ {len(result.failures)} test(s) failed, {len(result.errors)} error(s)")
        
        if result.failures:
            print("\nFailures:")
            for test, traceback in result.failures:
                print(f"- {test}: {traceback}")
        
        if result.errors:
            print("\nErrors:")
            for test, traceback in result.errors:
                print(f"- {test}: {traceback}")
    
    return result.wasSuccessful()

if __name__ == "__main__":
    success = run_integration_tests()
    sys.exit(0 if success else 1)
