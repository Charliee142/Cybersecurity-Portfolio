"""
train_model.py
==============
Trains a Random Forest classifier to detect phishing URLs.

Pipeline:
  1. Load dataset (CSV with url, label columns)
  2. Extract 32 features per URL
  3. Train/test split (80/20, stratified)
  4. Hyperparameter search via RandomizedSearchCV
  5. Evaluate with precision, recall, F1, ROC-AUC
  6. Analyse feature importance (SHAP-style)
  7. Save model + metadata to models/

Usage:
  python train_model.py                        # uses data/urls_dataset.csv
  python train_model.py --data my_data.csv     # custom dataset
  python train_model.py --generate             # generate data first
"""

import os
import sys
import json
import argparse
import time
from datetime import datetime

import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import (
    train_test_split, RandomizedSearchCV, StratifiedKFold, cross_val_score
)
from sklearn.metrics import (
    classification_report, confusion_matrix, roc_auc_score,
    precision_score, recall_score, f1_score, accuracy_score
)
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from feature_extractor import extract_features, feature_names
from dataset_generator import generate_dataset


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

MODEL_DIR = "models"
DEFAULT_DATA_PATH = "data/urls_dataset.csv"

RF_PARAM_GRID = {
    'clf__n_estimators':      [100, 200, 300, 500],
    'clf__max_depth':         [None, 10, 20, 30],
    'clf__min_samples_split': [2, 5, 10],
    'clf__min_samples_leaf':  [1, 2, 4],
    'clf__max_features':      ['sqrt', 'log2', None],
    'clf__class_weight':      ['balanced', None],
}


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def load_dataset(csv_path: str) -> tuple:
    """Load CSV dataset and extract features. Returns X, y arrays."""
    print(f"\n[1/5] Loading dataset from {csv_path} ...")
    df = pd.read_csv(csv_path)
    print(f"      {len(df)} URLs loaded (phishing: {df['label'].sum()}, "
          f"legitimate: {(df['label'] == 0).sum()})")

    print("[2/5] Extracting features ...")
    t0 = time.time()

    feature_rows = []
    failed = 0
    for url in df['url']:
        try:
            feature_rows.append(extract_features(str(url)))
        except Exception:
            feature_rows.append({k: 0.0 for k in feature_names()})
            failed += 1

    X = pd.DataFrame(feature_rows)
    y = df['label'].values

    elapsed = time.time() - t0
    print(f"      Features extracted in {elapsed:.1f}s "
          f"({failed} URLs failed extraction)")
    print(f"      Feature matrix: {X.shape[0]} samples × {X.shape[1]} features")
    return X.values, y, X.columns.tolist()


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def train(X, y, feature_cols: list, search: bool = True) -> dict:
    """Train model, evaluate, return results dict."""

    # Train/test split – stratified to preserve class balance
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"\n[3/5] Split: {len(X_train)} train / {len(X_test)} test")

    # Build pipeline (scaler not strictly needed for RF, but good practice)
    pipe = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', RandomForestClassifier(random_state=42, n_jobs=-1)),
    ])

    if search:
        print("[4/5] Hyperparameter search (RandomizedSearchCV, 5-fold CV) ...")
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        search_obj = RandomizedSearchCV(
            pipe, RF_PARAM_GRID,
            n_iter=20, cv=cv,
            scoring='f1', n_jobs=-1,
            random_state=42, verbose=0
        )
        search_obj.fit(X_train, y_train)
        model = search_obj.best_estimator_
        print(f"      Best CV F1: {search_obj.best_score_:.4f}")
        print(f"      Best params: {search_obj.best_params_}")
    else:
        print("[4/5] Training with default hyperparameters ...")
        pipe.set_params(
            clf__n_estimators=300,
            clf__max_depth=None,
            clf__class_weight='balanced',
        )
        pipe.fit(X_train, y_train)
        model = pipe

    # -----------------------------------------------------------------------
    # Evaluation
    # -----------------------------------------------------------------------
    print("\n[5/5] Evaluating on held-out test set ...")
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    metrics = {
        'accuracy':  round(accuracy_score(y_test, y_pred), 4),
        'precision': round(precision_score(y_test, y_pred), 4),
        'recall':    round(recall_score(y_test, y_pred), 4),
        'f1':        round(f1_score(y_test, y_pred), 4),
        'roc_auc':   round(roc_auc_score(y_test, y_prob), 4),
    }

    cm = confusion_matrix(y_test, y_pred)
    tn, fp, fn, tp = cm.ravel()

    print("\n" + "="*55)
    print("  MODEL EVALUATION RESULTS")
    print("="*55)
    print(f"  Accuracy : {metrics['accuracy']:.4f}")
    print(f"  Precision: {metrics['precision']:.4f}  (of URLs flagged, % truly phishing)")
    print(f"  Recall   : {metrics['recall']:.4f}  (of phishing URLs, % caught)")
    print(f"  F1 Score : {metrics['f1']:.4f}")
    print(f"  ROC-AUC  : {metrics['roc_auc']:.4f}")
    print(f"\n  Confusion Matrix:")
    print(f"    True Negatives  (legit correctly safe): {tn:>5}")
    print(f"    False Positives (legit flagged wrong) : {fp:>5}")
    print(f"    False Negatives (phishing missed)     : {fn:>5}")
    print(f"    True Positives  (phishing caught)     : {tp:>5}")
    print("="*55)

    # Cross-validation on full dataset
    cv_scores = cross_val_score(model, X, y, cv=5, scoring='f1')
    metrics['cv_f1_mean'] = round(cv_scores.mean(), 4)
    metrics['cv_f1_std']  = round(cv_scores.std(), 4)
    print(f"\n  5-Fold CV F1: {metrics['cv_f1_mean']:.4f} ± {metrics['cv_f1_std']:.4f}")

    # -----------------------------------------------------------------------
    # Feature importance
    # -----------------------------------------------------------------------
    rf_clf = model.named_steps['clf']
    importances = rf_clf.feature_importances_
    feat_imp = sorted(zip(feature_cols, importances),
                      key=lambda x: x[1], reverse=True)

    print("\n  Top 10 Most Important Features:")
    for rank, (fname, imp) in enumerate(feat_imp[:10], 1):
        bar = '█' * int(imp * 200)
        print(f"  {rank:2d}. {fname:<28} {imp:.4f}  {bar}")

    return {
        'model': model,
        'metrics': metrics,
        'feature_importance': feat_imp,
        'confusion_matrix': {'tn': int(tn), 'fp': int(fp),
                             'fn': int(fn), 'tp': int(tp)},
    }


# ---------------------------------------------------------------------------
# Save / load
# ---------------------------------------------------------------------------

def save_model(result: dict, feature_cols: list) -> str:
    """Persist model and metadata."""
    os.makedirs(MODEL_DIR, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    model_path = os.path.join(MODEL_DIR, 'phishing_rf_model.pkl')
    meta_path  = os.path.join(MODEL_DIR, 'model_metadata.json')

    joblib.dump(result['model'], model_path)

    metadata = {
        'trained_at': timestamp,
        'algorithm': 'RandomForestClassifier',
        'features': feature_cols,
        'n_features': len(feature_cols),
        'metrics': result['metrics'],
        'confusion_matrix': result['confusion_matrix'],
        'top_features': [
            {'feature': f, 'importance': round(imp, 6)}
            for f, imp in result['feature_importance'][:15]
        ],
        'model_path': model_path,
    }
    with open(meta_path, 'w') as f:
        json.dump(metadata, f, indent=2)

    print(f"\n  Model saved  → {model_path}")
    print(f"  Metadata saved → {meta_path}")
    return model_path


def load_model(model_path: str = None):
    """Load saved model. Returns (model, metadata)."""
    if model_path is None:
        model_path = os.path.join(MODEL_DIR, 'phishing_rf_model.pkl')
    meta_path = os.path.join(MODEL_DIR, 'model_metadata.json')

    if not os.path.exists(model_path):
        raise FileNotFoundError(
            f"No trained model at {model_path}. Run train_model.py first."
        )

    model = joblib.load(model_path)
    metadata = {}
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            metadata = json.load(f)

    return model, metadata


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description='Train phishing detection model')
    parser.add_argument('--data', default=DEFAULT_DATA_PATH, help='Path to CSV dataset')
    parser.add_argument('--generate', action='store_true',
                        help='Generate synthetic dataset before training')
    parser.add_argument('--no-search', action='store_true',
                        help='Skip hyperparameter search (faster, less optimal)')
    args = parser.parse_args()

    if args.generate or not os.path.exists(args.data):
        print("Generating dataset...")
        generate_dataset(n_phishing=2000, n_legitimate=2000, output_path=args.data)

    X, y, feature_cols = load_dataset(args.data)
    result = train(X, y, feature_cols, search=not args.no_search)
    save_model(result, feature_cols)

    print("\n✅ Training complete! You can now run:")
    print("   python detector.py --url https://example.com")
    print("   python api/app.py  (to start the REST API)")


if __name__ == '__main__':
    main()
