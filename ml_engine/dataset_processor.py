import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
import os
import pickle

class CyberDatasetProcessor:
    def __init__(self):
        self.label_encoders = {}
        self.scaler = StandardScaler()
        self.feature_columns = []
        
    def load_custom_dataset(self, dataset_path, dataset_type="csv"):
        """Load user's custom cybersecurity dataset"""
        print(f"📊 Loading dataset from: {dataset_path}")
        
        if dataset_type == "csv":
            df = pd.read_csv(dataset_path)
        elif dataset_type == "json":
            df = pd.read_json(dataset_path)
        else:
            raise ValueError("Supported formats: csv, json")
        
        print(f"✅ Dataset loaded: {df.shape[0]} samples, {df.shape[1]} features")
        return df
    
    def load_user_datasets(self):
        """Load user's specific cybersecurity datasets"""
        datasets = {}
        
        # Load CICIDS network flow data
        cicids_path = "data/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
        if os.path.exists(cicids_path):
            print("📊 Loading CICIDS network flow dataset...")
            cicids_df = pd.read_csv(cicids_path)
            datasets['cicids'] = self.preprocess_cicids(cicids_df)
            print(f"✅ CICIDS loaded: {cicids_df.shape[0]} samples")
        
        # Load phishing URL dataset
        phishing_path = "data/Dataset.csv"
        if os.path.exists(phishing_path):
            print("📊 Loading phishing URL dataset...")
            phishing_df = pd.read_csv(phishing_path)
            datasets['phishing'] = self.preprocess_phishing(phishing_df)
            print(f"✅ Phishing dataset loaded: {phishing_df.shape[0]} samples")
        
        # Load UNSW-NB15 dataset
        unsw_path = "data/UNSW-NB15_1.csv"
        if os.path.exists(unsw_path):
            print("📊 Loading UNSW-NB15 dataset...")
            unsw_df = pd.read_csv(unsw_path)
            datasets['unsw'] = self.preprocess_unsw(unsw_df)
            print(f"✅ UNSW-NB15 loaded: {unsw_df.shape[0]} samples")
        
        return datasets
    
    def preprocess_cicids(self, df):
        """Preprocess CICIDS network flow data"""
        print("🔄 Preprocessing CICIDS data...")
        
        # Select network flow features
        flow_features = [
            'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
            'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
            'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
            'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
            'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Max',
            'Fwd IAT Total', 'Fwd IAT Mean', 'Bwd IAT Total', 'Bwd IAT Mean',
            'Fwd PSH Flags', 'Bwd PSH Flags', 'Fwd URG Flags', 'Bwd URG Flags',
            'Min Packet Length', 'Max Packet Length', 'Packet Length Mean',
            'FIN Flag Count', 'SYN Flag Count', 'RST Flag Count', 'PSH Flag Count',
            'ACK Flag Count', 'URG Flag Count', 'Average Packet Size'
        ]
        
        # Select available features
        available_features = [col for col in flow_features if col in df.columns]
        if not available_features:
            # Use all numeric columns if standard features not found
            available_features = df.select_dtypes(include=[np.number]).columns.tolist()[:30]
        
        X = df[available_features].fillna(0)
        
        # Create labels based on 'Label' column (BENIGN vs attacks)
        if 'Label' in df.columns:
            y = (df['Label'] != 'BENIGN').astype(int)  # 1 for attacks, 0 for benign
        else:
            y = np.zeros(len(df))  # Default to benign if no label
        
        return {'X': X.values, 'y': y.values, 'features': available_features}
    
    def preprocess_phishing(self, df):
        """Preprocess phishing URL dataset"""
        print("🔄 Preprocessing phishing data...")
        
        # URL-based features for phishing detection
        url_features = [
            'url_length', 'number_of_dots_in_url', 'having_repeated_digits_in_url',
            'number_of_digits_in_url', 'number_of_special_char_in_url',
            'number_of_hyphens_in_url', 'number_of_slash_in_url',
            'domain_length', 'number_of_dots_in_domain', 'number_of_hyphens_in_domain',
            'having_special_characters_in_domain', 'having_digits_in_domain',
            'number_of_subdomains', 'average_subdomain_length',
            'having_path', 'path_length', 'having_query', 'having_fragment',
            'entropy_of_url', 'entropy_of_domain'
        ]
        
        # Select available features
        available_features = [col for col in url_features if col in df.columns]
        if not available_features:
            # Use all numeric columns except first (which is likely the target)
            available_features = df.select_dtypes(include=[np.number]).columns.tolist()[1:]
        
        X = df[available_features].fillna(0)
        
        # First column is typically the target (0=benign, 1=phishing)
        if 'Type' in df.columns:
            y = df['Type'].values
        else:
            y = df.iloc[:, 0].values  # First column as target
        
        return {'X': X.values, 'y': y, 'features': available_features}
    
    def preprocess_unsw(self, df):
        """Preprocess UNSW-NB15 dataset"""
        print("🔄 Preprocessing UNSW-NB15 data...")
        
        # Network features from UNSW-NB15
        network_features = [
            'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'sttl', 'dttl',
            'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit',
            'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat',
            'smean', 'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
            'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm',
            'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd',
            'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
        ]
        
        # Select available numeric features
        numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        available_features = [col for col in network_features if col in numeric_cols]
        
        if not available_features:
            # Use first 30 numeric columns
            available_features = numeric_cols[:30]
        
        X = df[available_features].fillna(0)
        
        # Map attack categories to our 4 types
        attack_mapping = {
            'Normal': 'normal',
            'DoS': 'dos',
            'Reconnaissance': 'port_scan',
            'Exploits': 'malware',
            'Generic': 'malware',
            'Fuzzers': 'malware',
            'Worms': 'malware',
            'Shellcode': 'malware',
            'Analysis': 'port_scan',
            'Backdoor': 'malware'
        }
        
        if 'attack_cat' in df.columns:
            y = df['attack_cat'].map(attack_mapping).fillna('normal')
        elif 'label' in df.columns:
            y = df['label'].map(attack_mapping).fillna('normal')
        else:
            y = np.array(['normal'] * len(df))
        
        return {'X': X.values, 'y': y, 'features': available_features, 'categories': True}

    def preprocess_for_attacks(self, df, target_column='attack_type'):
        """Preprocess dataset for 4 specific attack types"""
        print("🔄 Preprocessing dataset for DoS, Port Scan, Malware, Phishing detection...")
        
        # Map attack types to our 4 categories
        attack_mapping = {
            # DoS attacks
            'dos': ['dos', 'ddos', 'neptune', 'smurf', 'back', 'teardrop', 'pod', 'land'],
            # Port scanning
            'port_scan': ['portsweep', 'nmap', 'satan', 'ipsweep', 'mscan'],
            # Malware
            'malware': ['rootkit', 'buffer_overflow', 'loadmodule', 'perl', 'xterm', 'ps'],
            # Phishing
            'phishing': ['phf', 'guess_passwd', 'ftp_write', 'imap', 'warezmaster', 'warezclient']
        }
        
        # Create reverse mapping
        reverse_mapping = {}
        for category, attacks in attack_mapping.items():
            for attack in attacks:
                reverse_mapping[attack.lower()] = category
        
        # Add 'normal' traffic
        reverse_mapping['normal'] = 'normal'
        
        # Map attack types
        if target_column in df.columns:
            df['mapped_attack'] = df[target_column].str.lower().map(reverse_mapping)
            df = df.dropna(subset=['mapped_attack'])  # Remove unmapped attacks
        else:
            print(f"⚠️ Target column '{target_column}' not found. Available columns: {list(df.columns)}")
            return None
        
        # Select relevant features for network traffic analysis
        feature_candidates = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
            'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins',
            'logged_in', 'num_compromised', 'root_shell', 'su_attempted',
            'num_root', 'num_file_creations', 'num_shells', 'num_access_files',
            'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
            'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
            'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
            'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
            'dst_host_serror_rate', 'dst_host_srv_serror_rate',
            'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
        ]
        
        # Select available features
        available_features = [col for col in feature_candidates if col in df.columns]
        self.feature_columns = available_features
        
        if not available_features:
            print("⚠️ No standard network features found. Using all numeric columns.")
            numeric_columns = df.select_dtypes(include=[np.number]).columns.tolist()
            if target_column in numeric_columns:
                numeric_columns.remove(target_column)
            self.feature_columns = numeric_columns[:20]  # Limit to 20 features
        
        print(f"📋 Selected features: {len(self.feature_columns)} features")
        
        # Prepare feature matrix
        X = df[self.feature_columns].copy()
        y = df['mapped_attack']
        
        # Handle categorical features
        categorical_features = X.select_dtypes(include=['object']).columns
        for col in categorical_features:
            if col not in self.label_encoders:
                self.label_encoders[col] = LabelEncoder()
                X[col] = self.label_encoders[col].fit_transform(X[col].astype(str))
            else:
                X[col] = self.label_encoders[col].transform(X[col].astype(str))
        
        # Handle missing values
        X = X.fillna(X.mean())
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        print(f"✅ Preprocessing complete: {X_scaled.shape[0]} samples, {X_scaled.shape[1]} features")
        print(f"📊 Attack distribution: {y.value_counts().to_dict()}")
        
        return X_scaled, y
    
    def create_binary_datasets(self, X, y):
        """Create binary classification datasets for each attack type"""
        datasets = {}
        
        for attack_type in ['dos', 'port_scan', 'malware', 'phishing']:
            # Create binary labels (attack vs normal)
            binary_y = (y == attack_type).astype(int)
            
            # Balance dataset if needed
            attack_samples = np.sum(binary_y == 1)
            normal_samples = np.sum(binary_y == 0)
            
            if attack_samples > 0:
                print(f"🎯 {attack_type.upper()}: {attack_samples} attack samples, {normal_samples} normal samples")
                datasets[attack_type] = {
                    'X': X,
                    'y': binary_y,
                    'attack_samples': attack_samples,
                    'normal_samples': normal_samples
                }
            else:
                print(f"⚠️ No {attack_type} samples found in dataset")
        
        return datasets
    
    def save_preprocessor(self, path="models/preprocessor.pkl"):
        """Save preprocessing components"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        
        preprocessor_data = {
            'label_encoders': self.label_encoders,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns
        }
        
        with open(path, 'wb') as f:
            pickle.dump(preprocessor_data, f)
        
        print(f"💾 Preprocessor saved to: {path}")
    
    def load_preprocessor(self, path="models/preprocessor.pkl"):
        """Load preprocessing components"""
        if os.path.exists(path):
            with open(path, 'rb') as f:
                preprocessor_data = pickle.load(f)
            
            self.label_encoders = preprocessor_data['label_encoders']
            self.scaler = preprocessor_data['scaler']
            self.feature_columns = preprocessor_data['feature_columns']
            
            print(f"📂 Preprocessor loaded from: {path}")
            return True
        return False
