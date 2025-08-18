#!/usr/bin/env python3
"""
Cybersecurity ML Training Pipeline
Train models for DoS, Port Scanning, Malware, and Phishing detection
"""

import os
import json
import logging
from ml_engine.dataset_processor import CyberDatasetProcessor
from ml_engine.attack_models import CyberAttackModels

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def main():
    print("🔒 Cybersecurity ML Training Pipeline")
    print("=" * 50)
    
    # Check for user's datasets
    user_datasets = [
        'data/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv',
        'data/Dataset.csv',
        'data/UNSW-NB15_1.csv'
    ]
    
    missing_datasets = [path for path in user_datasets if not os.path.exists(path)]
    
    if missing_datasets:
        print("⚠️  Missing dataset files:")
        for dataset in missing_datasets:
            print(f"   - {dataset}")
        print("\n📁 Please place your datasets in the 'data/' folder:")
        print("   - Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv (CICIDS network flows)")
        print("   - Dataset.csv (Phishing URL detection)")
        print("   - UNSW-NB15_1.csv (Multi-attack dataset)")
        
        # Create data directory
        os.makedirs('data', exist_ok=True)
        print("\n📂 Created 'data/' directory. Please upload your CSV files there.")
        return
    
    # Initialize processors
    processor = CyberDatasetProcessor()
    
    print("📊 Loading your cybersecurity datasets...")
    datasets = processor.load_user_datasets()
    
    if not datasets:
        print("❌ No valid datasets found!")
        return
    
    # Combine and prepare training data for each attack type
    print("🔄 Preparing training data for 4 attack types...")
    
    training_data = {}
    all_X = []
    all_y = []
    
    # Process each dataset
    for dataset_name, data in datasets.items():
        print(f"\n📋 Processing {dataset_name.upper()} dataset...")
        
        X = data['X']
        y = data['y']
        
        if dataset_name == 'phishing':
            # Phishing dataset - direct binary classification
            training_data['phishing'] = {
                'X': X,
                'y': y,
                'samples': len(y),
                'positive_samples': sum(y)
            }
            print(f"   Phishing: {sum(y)} malicious, {len(y)-sum(y)} benign")
        
        elif dataset_name == 'unsw' and 'categories' in data:
            # UNSW dataset with multiple attack categories
            for attack_type in ['dos', 'port_scan', 'malware']:
                binary_y = (y == attack_type).astype(int)
                if sum(binary_y) > 0:
                    training_data[attack_type] = {
                        'X': X,
                        'y': binary_y,
                        'samples': len(binary_y),
                        'positive_samples': sum(binary_y)
                    }
                    print(f"   {attack_type.upper()}: {sum(binary_y)} attacks, {len(binary_y)-sum(binary_y)} normal")
        
        elif dataset_name == 'cicids':
            # CICIDS dataset - general network attacks
            # Can be used for DoS and general attack detection
            if 'dos' not in training_data:
                training_data['dos'] = {
                    'X': X,
                    'y': y,
                    'samples': len(y),
                    'positive_samples': sum(y)
                }
                print(f"   Network attacks: {sum(y)} attacks, {len(y)-sum(y)} benign")
    
    if not training_data:
        print("❌ No valid training data prepared!")
        return
    
    print(f"\n🎯 Training models for {len(training_data)} attack types...")
    
    # Train models for each attack type
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.svm import SVC
    from sklearn.neural_network import MLPClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
    import joblib
    
    os.makedirs('models', exist_ok=True)
    results = {}
    
    for attack_type, data in training_data.items():
        print(f"\n🤖 Training {attack_type.upper()} detection models...")
        
        X = data['X']
        y = data['y']
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Train multiple models
        models = {
            'random_forest': RandomForestClassifier(n_estimators=100, random_state=42),
            'svm': SVC(kernel='rbf', random_state=42),
            'neural_network': MLPClassifier(hidden_layer_sizes=(100, 50), random_state=42, max_iter=500)
        }
        
        best_model = None
        best_score = 0
        
        for model_name, model in models.items():
            print(f"   Training {model_name}...")
            
            try:
                model.fit(X_train, y_train)
                y_pred = model.predict(X_test)
                
                accuracy = accuracy_score(y_test, y_pred)
                f1 = f1_score(y_test, y_pred)
                precision = precision_score(y_test, y_pred)
                recall = recall_score(y_test, y_pred)
                
                print(f"     Accuracy: {accuracy:.4f}, F1: {f1:.4f}")
                
                if f1 > best_score:
                    best_score = f1
                    best_model = model_name
                    
                    # Save best model
                    model_path = f"models/{attack_type}_{model_name}.pkl"
                    joblib.dump(model, model_path)
                
                results[f"{attack_type}_{model_name}"] = {
                    'accuracy': accuracy,
                    'f1_score': f1,
                    'precision': precision,
                    'recall': recall
                }
                
            except Exception as e:
                print(f"     Error training {model_name}: {e}")
        
        if best_model:
            print(f"   ✅ Best model for {attack_type}: {best_model} (F1: {best_score:.4f})")
    
    # Save results
    with open('models/training_results.json', 'w') as f:
        json.dump(results, f, indent=2)
    
    print("\n📈 Training Results Summary:")
    print("=" * 50)
    
    for attack_type in training_data.keys():
        print(f"\n{attack_type.upper()} DETECTION:")
        attack_results = {k: v for k, v in results.items() if k.startswith(attack_type)}
        
        if attack_results:
            best_result = max(attack_results.items(), key=lambda x: x[1]['f1_score'])
            model_name = best_result[0].split('_', 1)[1]
            metrics = best_result[1]
            
            print(f"  Best Model: {model_name}")
            print(f"  Accuracy: {metrics['accuracy']:.4f}")
            print(f"  F1-Score: {metrics['f1_score']:.4f}")
            print(f"  Precision: {metrics['precision']:.4f}")
            print(f"  Recall: {metrics['recall']:.4f}")
    
    print("\n✅ Training completed successfully!")
    print("🚀 Models saved in 'models/' directory!")
    print("📊 Results saved to 'models/training_results.json'")

if __name__ == "__main__":
    main()
