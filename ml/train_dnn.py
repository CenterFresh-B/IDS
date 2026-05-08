"""
Train a DNN (using scikit-learn MLPClassifier) on NSL-KDD style data.
Saves model, preprocessor, and metrics for use in inference.
"""
import sys
import os
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
import json

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from ml.preprocess import Preprocessor, DATASETS_DIR, MODELS_DIR
from sklearn.neural_network import MLPClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, classification_report)


def train_dnn():
    print('[*] Loading dataset...')
    dataset_path = DATASETS_DIR / 'nsl_kdd_sample.csv'
    if not dataset_path.exists():
        print('[!] Dataset not found. Generating synthetic dataset first...')
        from ml.generate_dataset import generate_dataset
        generate_dataset(6000)

    preprocessor = Preprocessor()
    df = preprocessor.load_and_prepare(str(dataset_path), has_label=True)
    X, y = preprocessor.fit_transform(df)

    print(f'[*] Dataset shape: {X.shape}, Attack rate: {y.mean():.1%}')

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print('[*] Training DNN (MLP) model...')
    model = MLPClassifier(
        hidden_layer_sizes=(128, 64, 32),
        activation='relu',
        solver='adam',
        alpha=0.001,
        batch_size=64,
        learning_rate='adaptive',
        max_iter=200,
        random_state=42,
        early_stopping=True,
        validation_fraction=0.1,
        n_iter_no_change=10,
        verbose=False,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)

    print(f'\n[OK] DNN Training Complete')
    print(f'    Accuracy:  {acc:.4f}')
    print(f'    Precision: {prec:.4f}')
    print(f'    Recall:    {rec:.4f}')
    print(f'    F1-Score:  {f1:.4f}')
    print('\n', classification_report(y_test, y_pred, target_names=['Normal', 'Attack']))

    # Save artifacts
    MODELS_DIR.mkdir(exist_ok=True)
    joblib.dump(model, MODELS_DIR / 'dnn_model.pkl')
    preprocessor.save(MODELS_DIR / 'preprocessor.pkl')

    metrics = {'model': 'DNN', 'accuracy': acc, 'precision': prec,
               'recall': rec, 'f1_score': f1, 'dataset': 'NSL-KDD Synthetic'}
    with open(MODELS_DIR / 'dnn_metrics.json', 'w') as f:
        json.dump(metrics, f, indent=2)

    print(f'\n[OK] Model saved -> {MODELS_DIR}/dnn_model.pkl')
    print(f'[OK] Preprocessor saved -> {MODELS_DIR}/preprocessor.pkl')
    return model, preprocessor, metrics


if __name__ == '__main__':
    train_dnn()
