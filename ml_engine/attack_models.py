from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import GridSearchCV, cross_val_score
import numpy as np
import pickle
import os
import json

class CyberAttackModels:
    def __init__(self):
        self.models = {}
        self.best_params = {}
        self.performance_metrics = {}
        self.rl_integration = None
    
    def create_model_ensemble(self, attack_type):
        """Create ensemble of models for specific attack type"""
        models = {}
        
        # Random Forest - Good for feature importance
        models['random_forest'] = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1
        )
        
        # Gradient Boosting - High accuracy
        models['gradient_boosting'] = GradientBoostingClassifier(
            n_estimators=150,
            learning_rate=0.1,
            max_depth=8,
            random_state=42
        )
        
        # SVM - Good for complex patterns
        models['svm'] = SVC(
            kernel='rbf',
            C=1.0,
            gamma='scale',
            probability=True,
            random_state=42
        )
        
        # Neural Network - Deep learning approach
        models['neural_network'] = MLPClassifier(
            hidden_layer_sizes=(100, 50, 25),
            activation='relu',
            solver='adam',
            alpha=0.001,
            learning_rate='adaptive',
            max_iter=500,
            random_state=42
        )
        
        # Logistic Regression - Fast baseline
        models['logistic_regression'] = LogisticRegression(
            C=1.0,
            solver='liblinear',
            random_state=42
        )
        
        return models
    
    def optimize_hyperparameters(self, model, X_train, y_train, attack_type):
        """Optimize hyperparameters using GridSearch"""
        param_grids = {
            'random_forest': {
                'n_estimators': [100, 200, 300],
                'max_depth': [10, 15, 20],
                'min_samples_split': [2, 5, 10]
            },
            'gradient_boosting': {
                'n_estimators': [100, 150, 200],
                'learning_rate': [0.05, 0.1, 0.15],
                'max_depth': [6, 8, 10]
            },
            'svm': {
                'C': [0.1, 1, 10],
                'gamma': ['scale', 'auto', 0.001, 0.01]
            },
            'neural_network': {
                'hidden_layer_sizes': [(50,), (100, 50), (100, 50, 25)],
                'alpha': [0.0001, 0.001, 0.01]
            }
        }
        
        model_name = model.__class__.__name__.lower()
        for key in param_grids:
            if key in model_name:
                param_grid = param_grids[key]
                break
        else:
            return model  # No optimization for this model
        
        print(f"Optimizing {model_name} for {attack_type}...")
        
        grid_search = GridSearchCV(
            model, param_grid, cv=5, scoring='f1_weighted', n_jobs=-1
        )
        grid_search.fit(X_train, y_train)
        
        self.best_params[f"{attack_type}_{model_name}"] = grid_search.best_params_
        return grid_search.best_estimator_
    
    def train_attack_models(self, training_data):
        """Train models for all attack types"""
        for attack_type, data in training_data.items():
            print(f"\nTraining models for {attack_type}...")
            
            X_train, X_test = data['X_train'], data['X_test']
            y_train, y_test = data['y_train'], data['y_test']
            
            # Create model ensemble
            models = self.create_model_ensemble(attack_type)
            trained_models = {}
            
            for model_name, model in models.items():
                print(f"Training {model_name}...")
                
                # Optimize hyperparameters
                optimized_model = self.optimize_hyperparameters(
                    model, X_train, y_train, attack_type
                )
                
                # Train the model
                optimized_model.fit(X_train, y_train)
                
                # Evaluate model
                y_pred = optimized_model.predict(X_test)
                y_pred_proba = optimized_model.predict_proba(X_test)[:, 1] if hasattr(optimized_model, 'predict_proba') else None
                
                # Calculate metrics
                metrics = self.calculate_metrics(y_test, y_pred, y_pred_proba)
                
                # Cross-validation score
                cv_scores = cross_val_score(optimized_model, X_train, y_train, cv=5, scoring='f1_weighted')
                metrics['cv_mean'] = cv_scores.mean()
                metrics['cv_std'] = cv_scores.std()
                
                trained_models[model_name] = optimized_model
                self.performance_metrics[f"{attack_type}_{model_name}"] = metrics
                
                print(f"{model_name} - F1: {metrics['f1_score']:.4f}, Accuracy: {metrics['accuracy']:.4f}")
            
            self.models[attack_type] = trained_models
            
            # Select best model for this attack type
            best_model = self.select_best_model(attack_type)
            print(f"Best model for {attack_type}: {best_model}")
    
    def calculate_metrics(self, y_true, y_pred, y_pred_proba=None):
        """Calculate comprehensive performance metrics"""
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
        
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted'),
            'recall': recall_score(y_true, y_pred, average='weighted'),
            'f1_score': f1_score(y_true, y_pred, average='weighted')
        }
        
        if y_pred_proba is not None:
            try:
                metrics['auc_roc'] = roc_auc_score(y_true, y_pred_proba)
            except:
                metrics['auc_roc'] = 0.0
        
        return metrics
    
    def select_best_model(self, attack_type):
        """Select best performing model for attack type"""
        best_score = 0
        best_model = None
        
        for model_name in self.models[attack_type].keys():
            metrics_key = f"{attack_type}_{model_name}"
            if metrics_key in self.performance_metrics:
                # Weighted score combining F1 and accuracy
                score = (self.performance_metrics[metrics_key]['f1_score'] * 0.6 + 
                        self.performance_metrics[metrics_key]['accuracy'] * 0.4)
                
                if score > best_score:
                    best_score = score
                    best_model = model_name
        
        return best_model
    
    def predict_attack(self, X, attack_type, use_ensemble=True):
        """Predict attack using trained models"""
        if attack_type not in self.models:
            return None, 0.0
        
        if use_ensemble:
            # Ensemble prediction
            predictions = []
            probabilities = []
            
            for model_name, model in self.models[attack_type].items():
                pred = model.predict(X)
                predictions.append(pred)
                
                if hasattr(model, 'predict_proba'):
                    prob = model.predict_proba(X)[:, 1]
                    probabilities.append(prob)
            
            # Majority voting for prediction
            ensemble_pred = np.array(predictions).mean(axis=0) > 0.5
            ensemble_prob = np.array(probabilities).mean(axis=0) if probabilities else np.ones(len(X)) * 0.5
            
            return ensemble_pred, ensemble_prob
        else:
            # Use best model only
            best_model_name = self.select_best_model(attack_type)
            best_model = self.models[attack_type][best_model_name]
            
            pred = best_model.predict(X)
            prob = best_model.predict_proba(X)[:, 1] if hasattr(best_model, 'predict_proba') else np.ones(len(X)) * 0.5
            
            return pred, prob
    
    def save_models(self, save_dir='models'):
        """Save all trained models"""
        os.makedirs(save_dir, exist_ok=True)
        
        for attack_type, models in self.models.items():
            for model_name, model in models.items():
                filename = f"{save_dir}/{attack_type}_{model_name}.pkl"
                with open(filename, 'wb') as f:
                    pickle.dump(model, f)
        
        # Save performance metrics
        with open(f"{save_dir}/performance_metrics.json", 'w') as f:
            json.dump(self.performance_metrics, f, indent=2)
        
        # Save best parameters
        with open(f"{save_dir}/best_parameters.json", 'w') as f:
            json.dump(self.best_params, f, indent=2)
        
        print(f"Models saved to {save_dir}/")
    
    def load_models(self, save_dir='models'):
        """Load pre-trained models"""
        self.models = {}
        
        for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
            self.models[attack_type] = {}
            
            for model_name in ['random_forest', 'gradient_boosting', 'svm', 'neural_network', 'logistic_regression']:
                filename = f"{save_dir}/{attack_type}_{model_name}.pkl"
                if os.path.exists(filename):
                    with open(filename, 'rb') as f:
                        self.models[attack_type][model_name] = pickle.load(f)
        
        # Load performance metrics
        metrics_file = f"{save_dir}/performance_metrics.json"
        if os.path.exists(metrics_file):
            with open(metrics_file, 'r') as f:
                self.performance_metrics = json.load(f)
        
        print("Models loaded successfully!")
    
    def enable_rl_integration(self):
        """Enable Reinforcement Learning integration"""
        from .reinforcement_learning import HybridCyberDefense
        
        self.rl_integration = HybridCyberDefense()
        self.rl_integration.initialize(self)
        print("RL integration enabled!")
    
    def predict_with_rl_response(self, X, attack_type):
        """Predict attack and get RL-based response recommendation"""
        if self.rl_integration:
            # Use hybrid ML + RL system
            return self.rl_integration.detect_and_respond(X[0], attack_type)
        else:
            # Fallback to standard ML prediction
            pred, prob = self.predict_attack(X, attack_type)
            return {
                'attack_detected': bool(pred[0]) if len(pred) > 0 else False,
                'confidence': float(prob[0]) if len(prob) > 0 else 0.0,
                'recommended_action': 'monitor',
                'action_code': 0
            }
