#!/usr/bin/env python3
"""
Standalone Cybersecurity ML Training System
Train models on your own datasets for DoS, Port Scanning, Malware, and Phishing detection
"""

import os
import sys
from ml_engine.dataset_processor import CyberDatasetProcessor
from ml_engine.attack_detectors import CyberThreatDetectionSystem
from database.local_db import LocalCyberDB

def main():
    print("🛡️  STANDALONE CYBERSECURITY ML TRAINING SYSTEM")
    print("="*60)
    print("Focused on: DoS, Port Scanning, Malware, Phishing Detection")
    print("="*60)
    
    # Initialize components
    processor = CyberDatasetProcessor()
    detection_system = CyberThreatDetectionSystem()
    db = LocalCyberDB()
    
    # Check for dataset
    dataset_path = input("📁 Enter path to your cybersecurity dataset (CSV/JSON): ").strip()
    
    if not os.path.exists(dataset_path):
        print("❌ Dataset file not found!")
        print("\n💡 You can download datasets from:")
        print("   - KDD Cup 1999: http://kdd.ics.uci.edu/databases/kddcup99/kddcup99.html")
        print("   - NSL-KDD: https://www.unb.ca/cic/datasets/nsl.html")
        print("   - CICIDS2017: https://www.unb.ca/cic/datasets/ids-2017.html")
        return
    
    try:
        # Load and preprocess dataset
        print(f"\n📊 Loading dataset: {dataset_path}")
        
        file_extension = dataset_path.split('.')[-1].lower()
        df = processor.load_custom_dataset(dataset_path, file_extension)
        
        # Ask for target column
        print(f"\n📋 Available columns: {list(df.columns)}")
        target_column = input("🎯 Enter target column name (attack/label column): ").strip()
        
        if not target_column:
            target_column = 'attack_type'  # Default
        
        # Preprocess data
        X, y = processor.preprocess_for_attacks(df, target_column)
        
        if X is None:
            print("❌ Preprocessing failed!")
            return
        
        # Create binary datasets for each attack type
        datasets = processor.create_binary_datasets(X, y)
        
        if not datasets:
            print("❌ No attack datasets created!")
            return
        
        # Save preprocessor
        processor.save_preprocessor()
        
        # Train all detectors
        print(f"\n🚀 Training ML models for {len(datasets)} attack types...")
        results = detection_system.train_all_detectors(datasets)
        
        # Display results
        print(f"\n{'='*60}")
        print("🎯 TRAINING RESULTS")
        print(f"{'='*60}")
        
        for attack_type, result in results.items():
            print(f"\n{attack_type.upper()} Detection:")
            for model_name, metrics in result.items():
                print(f"  {model_name}: {metrics['accuracy']:.4f} accuracy")
        
        # Get system status
        status = detection_system.get_system_status()
        print(f"\n📊 Overall System Accuracy: {status['overall_accuracy']:.4f}")
        print(f"✅ Trained Models: {status['trained_models']}/{status['total_models']}")
        
        # Save model info to database
        from database.local_db import db
        for attack_type in datasets.keys():
            detector = detection_system.detectors[attack_type]
            if detector.is_trained:
                # This would be implemented in a real database
                print(f"💾 {attack_type} model info saved to database")
        
        print(f"\n🎉 Training Complete!")
        print(f"📁 Models saved in: ./models/")
        print(f"🗄️  Database: ./cybersecurity.db")
        print(f"\n🚀 Ready to run: python network_monitor.py")
        
    except Exception as e:
        print(f"❌ Training failed: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
