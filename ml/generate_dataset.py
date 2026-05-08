"""
Dataset generator for NSL-KDD style synthetic training data.
Generates realistic-looking network traffic samples for demo/training purposes.
"""
import numpy as np
import pandas as pd
from pathlib import Path

DATASETS_DIR = Path(__file__).resolve().parent / 'datasets'

np.random.seed(42)

PROTOCOLS = ['tcp', 'udp', 'icmp']
SERVICES = ['http', 'ftp', 'ssh', 'smtp', 'dns', 'private', 'domain_u', 'auth']
FLAGS = ['SF', 'S0', 'REJ', 'RSTO', 'SH', 'RSTR', 'S1', 'S2', 'S3', 'OTH']
ATTACK_LABELS = {
    'normal': 0.40,
    'neptune': 0.20,
    'ipsweep': 0.10,
    'portsweep': 0.08,
    'smurf': 0.07,
    'ftp_write': 0.05,
    'guess_passwd': 0.04,
    'buffer_overflow': 0.03,
    'back': 0.03,
}


def generate_row(label):
    is_attack = label != 'normal'
    base = {
        'duration': np.random.exponential(5) if not is_attack else np.random.exponential(0.5),
        'protocol_type': np.random.choice(PROTOCOLS, p=[0.6, 0.3, 0.1] if not is_attack else [0.3, 0.4, 0.3]),
        'service': np.random.choice(SERVICES),
        'flag': np.random.choice(FLAGS, p=[0.8, 0.05, 0.05, 0.02, 0.02, 0.02, 0.01, 0.01, 0.01, 0.01] if not is_attack
                                  else [0.2, 0.3, 0.2, 0.1, 0.05, 0.05, 0.04, 0.03, 0.02, 0.01]),
        'src_bytes': int(np.random.exponential(1000)) if not is_attack else int(np.random.exponential(100000)),
        'dst_bytes': int(np.random.exponential(2000)) if not is_attack else int(np.random.exponential(50)),
        'land': 0,
        'wrong_fragment': 0 if not is_attack else np.random.randint(0, 3),
        'urgent': 0,
        'hot': np.random.randint(0, 5) if not is_attack else np.random.randint(0, 30),
        'num_failed_logins': 0 if not is_attack else np.random.randint(0, 5),
        'logged_in': 1 if not is_attack else np.random.randint(0, 2),
        'num_compromised': 0 if not is_attack else np.random.randint(0, 10),
        'root_shell': 0,
        'su_attempted': 0,
        'num_root': 0 if not is_attack else np.random.randint(0, 5),
        'num_file_creations': 0,
        'num_shells': 0,
        'num_access_files': 0,
        'num_outbound_cmds': 0,
        'is_host_login': 0,
        'is_guest_login': 0,
        'count': np.random.randint(1, 50) if not is_attack else np.random.randint(200, 511),
        'srv_count': np.random.randint(1, 50) if not is_attack else np.random.randint(200, 511),
        'serror_rate': round(np.random.uniform(0, 0.1), 2) if not is_attack else round(np.random.uniform(0.6, 1.0), 2),
        'srv_serror_rate': round(np.random.uniform(0, 0.1), 2),
        'rerror_rate': round(np.random.uniform(0, 0.05), 2),
        'srv_rerror_rate': round(np.random.uniform(0, 0.05), 2),
        'same_srv_rate': round(np.random.uniform(0.7, 1.0), 2) if not is_attack else round(np.random.uniform(0, 0.3), 2),
        'diff_srv_rate': round(np.random.uniform(0, 0.3), 2),
        'srv_diff_host_rate': round(np.random.uniform(0, 0.1), 2),
        'dst_host_count': np.random.randint(1, 100),
        'dst_host_srv_count': np.random.randint(1, 100),
        'dst_host_same_srv_rate': round(np.random.uniform(0, 1), 2),
        'dst_host_diff_srv_rate': round(np.random.uniform(0, 0.5), 2),
        'dst_host_same_src_port_rate': round(np.random.uniform(0, 1), 2),
        'dst_host_srv_diff_host_rate': round(np.random.uniform(0, 0.5), 2),
        'dst_host_serror_rate': round(np.random.uniform(0, 0.1), 2),
        'dst_host_srv_serror_rate': round(np.random.uniform(0, 0.1), 2),
        'dst_host_rerror_rate': round(np.random.uniform(0, 0.05), 2),
        'dst_host_srv_rerror_rate': round(np.random.uniform(0, 0.05), 2),
        'label': label,
    }
    return base


def generate_dataset(n_samples=5000, output_file='nsl_kdd_sample.csv'):
    labels = list(ATTACK_LABELS.keys())
    probs = list(ATTACK_LABELS.values())
    chosen_labels = np.random.choice(labels, size=n_samples, p=probs)
    rows = [generate_row(lbl) for lbl in chosen_labels]
    df = pd.DataFrame(rows)
    out_path = DATASETS_DIR / output_file
    df.to_csv(out_path, index=False, header=False)
    print(f'[OK] Generated {n_samples} samples -> {out_path}')
    # Also save a small labeled test file with header for users
    sample_df = df.head(50).copy()
    sample_df.to_csv(DATASETS_DIR / 'sample_upload.csv', index=False, header=True)
    print(f'[OK] Sample upload file -> {DATASETS_DIR}/sample_upload.csv')
    return df


if __name__ == '__main__':
    generate_dataset(6000)
