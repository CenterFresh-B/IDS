import os
import sys
import django
import pandas as pd
import numpy as np
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'ids_project.settings')

from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import joblib
import json

MODELS_DIR = PROJECT_ROOT / 'ml' / 'models'
DATASETS_DIR = PROJECT_ROOT / 'ml' / 'datasets'

# NSL-KDD feature names
NSL_KDD_FEATURES = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'label'
]

CATEGORICAL_COLS = ['protocol_type', 'service', 'flag']

ATTACK_MAP = {
    'normal': 'normal',
    'neptune': 'dos', 'back': 'dos', 'land': 'dos', 'pod': 'dos',
    'smurf': 'dos', 'teardrop': 'dos', 'apache2': 'dos', 'udpstorm': 'dos',
    'processtable': 'dos', 'worm': 'dos',
    'ipsweep': 'probe', 'nmap': 'probe', 'portsweep': 'probe', 'satan': 'probe',
    'mscan': 'probe', 'saint': 'probe',
    'ftp_write': 'r2l', 'guess_passwd': 'r2l', 'imap': 'r2l', 'multihop': 'r2l',
    'phf': 'r2l', 'spy': 'r2l', 'warezclient': 'r2l', 'warezmaster': 'r2l',
    'buffer_overflow': 'u2r', 'loadmodule': 'u2r', 'perl': 'u2r', 'rootkit': 'u2r',
    'httptunnel': 'u2r', 'ps': 'u2r', 'sqlattack': 'u2r', 'xterm': 'u2r',
}


class Preprocessor:
    """Handles all data preprocessing for NSL-KDD style data."""

    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.encoders = {}
        self.feature_cols = None
        self.fitted = False

    def map_attack_type(self, label):
        label_clean = label.strip().rstrip('.')
        return ATTACK_MAP.get(label_clean.lower(), 'unknown')

    def load_and_prepare(self, filepath, has_label=True):
        """Load CSV and prepare features."""
        df = pd.read_csv(filepath, header=None)
        if has_label:
            if len(df.columns) == len(NSL_KDD_FEATURES):
                df.columns = NSL_KDD_FEATURES
            elif len(df.columns) == len(NSL_KDD_FEATURES) + 1:
                # Extra difficulty column
                df.columns = NSL_KDD_FEATURES + ['difficulty']
                df = df.drop(columns=['difficulty'])
            else:
                # Auto-assign numerical features
                n_cols = len(df.columns)
                df.columns = [f'feat_{i}' for i in range(n_cols - 1)] + ['label']
        else:
            df.columns = [f'feat_{i}' for i in range(len(df.columns))]
        return df

    def fit_transform(self, df):
        """Fit encoders and scaler, return X, y."""
        # Map label
        if 'label' in df.columns:
            df['attack_category'] = df['label'].apply(self.map_attack_type)
            y_raw = df['attack_category'].values
            y = (y_raw != 'normal').astype(int)  # Binary: 0=normal, 1=attack
            df_features = df.drop(columns=['label', 'attack_category'])
        else:
            y = None
            df_features = df.copy()

        # Encode categoricals
        for col in CATEGORICAL_COLS:
            if col in df_features.columns:
                le = LabelEncoder()
                df_features[col] = le.fit_transform(df_features[col].astype(str))
                self.encoders[col] = le

        self.feature_cols = list(df_features.columns)
        X = df_features.values.astype(float)
        X = self.scaler.fit_transform(X)
        self.fitted = True
        return X, y

    def transform(self, df):
        """Transform new data using fitted encoders/scaler."""
        if 'label' in df.columns:
            df = df.drop(columns=['label'])
        if 'attack_category' in df.columns:
            df = df.drop(columns=['attack_category'])
        if 'difficulty' in df.columns:
            df = df.drop(columns=['difficulty'])

        for col in CATEGORICAL_COLS:
            if col in df.columns:
                if col in self.encoders:
                    le = self.encoders[col]
                    df[col] = df[col].apply(
                        lambda x: le.transform([str(x)])[0]
                        if str(x) in le.classes_ else 0
                    )
                else:
                    df[col] = 0

        if self.feature_cols:
            for col in self.feature_cols:
                if col not in df.columns:
                    df[col] = 0
            df = df[self.feature_cols]

        X = df.values.astype(float)
        return self.scaler.transform(X)

    def save(self, path):
        joblib.dump({'scaler': self.scaler, 'encoders': self.encoders,
                     'feature_cols': self.feature_cols}, path)

    @classmethod
    def load(cls, path):
        obj = cls()
        data = joblib.load(path)
        obj.scaler = data['scaler']
        obj.encoders = data['encoders']
        obj.feature_cols = data['feature_cols']
        obj.fitted = True
        return obj
