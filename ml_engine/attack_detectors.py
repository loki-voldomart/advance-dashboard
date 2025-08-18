import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.neural_network import MLPClassifier
from sklearn.svm import SVC
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.model_selection import train_test_split, GridSearchCV
import pickle
import os
from datetime import datetime

class AttackDetector:
    def __init__(self, attack_type):
        self.attack_type = attack_type
        self.models = {}
        self.best_model = None
        self.accuracy = 0.0
        self.is_trained = False
        
    def train_ensemble(self, X, y):
        """Train ensemble of models for specific attack type"""
        print(f"🚀 Training {self.attack_type.upper()} detection models...")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
        
        # Define models with optimized parameters
        models = {
            'random_forest': RandomForestClassifier(
                n_estimators=200,
                max_depth=15,
                min_samples_split=5,
                min_samples_leaf=2,
                random_state=42,
                n_jobs=-1
            ),
            'neural_network': MLPClassifier(
                hidden_layer_sizes=(100, 50, 25),
                activation='relu',
                solver='adam',
                alpha=0.001,
                max_iter=500,
                random_state=42
            ),
            'svm': SVC(
                kernel='rbf',
                C=1.0,
                gamma='scale',
                probability=True,
                random_state=42
            )
        }
        
        best_accuracy = 0
        results = {}
        
        # Train and evaluate each model
        for name, model in models.items():
            print(f"  📊 Training {name}...")
            
            try:
                model.fit(X_train, y_train)
                y_pred = model.predict(X_test)
                accuracy = accuracy_score(y_test, y_pred)
                
                self.models[name] = model
                results[name] = {
                    'accuracy': accuracy,
                    'model': model,
                    'predictions': y_pred
                }
                
                print(f"    ✅ {name}: {accuracy:.4f} accuracy")
                
                if accuracy > best_accuracy:
                    best_accuracy = accuracy
                    self.best_model = model
                    self.accuracy = accuracy
                    
            except Exception as e:
                print(f"    ❌ {name} failed: {str(e)}")
        
        # Add anomaly detection for unknown attacks
        if self.attack_type in ['malware', 'phishing']:
            print(f"  🔍 Training anomaly detector for {self.attack_type}...")
            anomaly_detector = IsolationForest(
                contamination=0.1,
                random_state=42,
                n_jobs=-1
            )
            anomaly_detector.fit(X_train[y_train == 0])  # Train on normal traffic
            self.models['anomaly_detector'] = anomaly_detector
        
        self.is_trained = True
        print(f"🎯 Best model for {self.attack_type}: {best_accuracy:.4f} accuracy")
        
        return results
    
    def predict(self, X, use_ensemble=True):
        """Predict attack probability"""
        if not self.is_trained:
            return np.array([0.0] * len(X))
        
        if use_ensemble and len(self.models) > 1:
            # Ensemble prediction
            predictions = []
            weights = []
            
            for name, model in self.models.items():
                if name == 'anomaly_detector':
                    continue
                    
                try:
                    if hasattr(model, 'predict_proba'):
                        pred_proba = model.predict_proba(X)
                        if pred_proba.shape[1] > 1:
                            predictions.append(pred_proba[:, 1])  # Probability of attack
                        else:
                            predictions.append(pred_proba[:, 0])
                    else:
                        pred = model.predict(X)
                        predictions.append(pred.astype(float))
                    
                    # Weight by model accuracy (you could use more sophisticated weighting)
                    weights.append(1.0)
                    
                except Exception as e:
                    print(f"⚠️ Model {name} prediction failed: {str(e)}")
                    continue
            
            if predictions:
                # Weighted average
                ensemble_pred = np.average(predictions, axis=0, weights=weights)
                return ensemble_pred
            else:
                return np.array([0.0] * len(X))
        
        elif self.best_model:
            # Single best model prediction
            try:
                if hasattr(self.best_model, 'predict_proba'):
                    pred_proba = self.best_model.predict_proba(X)
                    if pred_proba.shape[1] > 1:
                        return pred_proba[:, 1]
                    else:
                        return pred_proba[:, 0]
                else:
                    return self.best_model.predict(X).astype(float)
            except Exception as e:
                print(f"⚠️ Prediction failed: {str(e)}")
                return np.array([0.0] * len(X))
        
        return np.array([0.0] * len(X))
    
    def save_model(self, path):
        """Save trained model"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        
        model_data = {
            'attack_type': self.attack_type,
            'models': self.models,
            'best_model': self.best_model,
            'accuracy': self.accuracy,
            'is_trained': self.is_trained,
            'trained_at': datetime.now().isoformat()
        }
        
        with open(path, 'wb') as f:
            pickle.dump(model_data, f)
        
        print(f"💾 {self.attack_type} model saved to: {path}")
    
    def load_model(self, path):
        """Load trained model"""
        if os.path.exists(path):
            with open(path, 'rb') as f:
                model_data = pickle.load(f)
            
            self.attack_type = model_data['attack_type']
            self.models = model_data['models']
            self.best_model = model_data['best_model']
            self.accuracy = model_data['accuracy']
            self.is_trained = model_data['is_trained']
            
            print(f"📂 {self.attack_type} model loaded: {self.accuracy:.4f} accuracy")
            return True
        return False

class CyberThreatDetectionSystem:
    def __init__(self):
        self.detectors = {}
        self.attack_types = ['dos', 'port_scan', 'malware', 'phishing']
        
        # Initialize detectors for each attack type
        for attack_type in self.attack_types:
            self.detectors[attack_type] = AttackDetector(attack_type)
    
    def train_all_detectors(self, datasets):
        """Train all attack detectors"""
        print("🎯 Training all attack detection models...")
        
        results = {}
        for attack_type in self.attack_types:
            if attack_type in datasets:
                print(f"\n{'='*50}")
                print(f"Training {attack_type.upper()} Detector")
                print(f"{'='*50}")
                
                X = datasets[attack_type]['X']
                y = datasets[attack_type]['y']
                
                detector_results = self.detectors[attack_type].train_ensemble(X, y)
                results[attack_type] = detector_results
                
                # Save model
                model_path = f"models/{attack_type}_detector.pkl"
                self.detectors[attack_type].save_model(model_path)
            else:
                print(f"⚠️ No data available for {attack_type}")
        
        return results
    
    def analyze_network_traffic(self, network_features):
        """Analyze network traffic for all attack types"""
        threat_scores = {}
        
        for attack_type in self.attack_types:
            if self.detectors[attack_type].is_trained:
                scores = self.detectors[attack_type].predict(network_features)
                threat_scores[attack_type] = scores
            else:
                threat_scores[attack_type] = np.array([0.0] * len(network_features))
        
        return threat_scores
    
    def load_all_models(self):
        """Load all trained models"""
        print("📂 Loading trained models...")
        
        for attack_type in self.attack_types:
            model_path = f"models/{attack_type}_detector.pkl"
            if self.detectors[attack_type].load_model(model_path):
                print(f"✅ {attack_type} detector loaded")
            else:
                print(f"⚠️ {attack_type} detector not found - needs training")
    
    def get_system_status(self):
        """Get status of all detection systems"""
        status = {}
        total_accuracy = 0
        trained_models = 0
        
        for attack_type in self.attack_types:
            detector = self.detectors[attack_type]
            status[attack_type] = {
                'trained': detector.is_trained,
                'accuracy': detector.accuracy if detector.is_trained else 0.0,
                'models_count': len(detector.models)
            }
            
            if detector.is_trained:
                total_accuracy += detector.accuracy
                trained_models += 1
        
        overall_accuracy = total_accuracy / trained_models if trained_models > 0 else 0.0
        
        return {
            'individual_status': status,
            'overall_accuracy': overall_accuracy,
            'trained_models': trained_models,
            'total_models': len(self.attack_types)
        }
