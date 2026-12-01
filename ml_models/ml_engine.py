import os
import json
import joblib
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.neural_network import MLPClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from xgboost import XGBClassifier

ARTIFACTS_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
os.makedirs(ARTIFACTS_DIR, exist_ok=True)

FEATURE_NAMES = [
    "entropy",
    "file_size_kb",
    "suspicious_ext_flag",
    "suspicious_strings_count",
    "crypto_api_hits",
    "shadow_copy_hits",
    "ransom_note_hits",
    "pe_anomaly_score",
    "printable_ratio",
    "null_byte_ratio",
]

CLASS_LABELS = {0: "Benign", 1: "Suspicious", 2: "Ransomware"}
LABEL_TO_IDX = {"Benign": 0, "Suspicious": 1, "Ransomware": 2}


def generate_synthetic_dataset(n_samples: int = 1800, seed: int = 42):
    """Generate a realistic multi-class behavioral feature dataset for static ransomware analysis."""
    rng = np.random.default_rng(seed)
    per_class = n_samples // 3

    # Class 0: Benign files
    benign = np.column_stack([
        rng.normal(4.2, 0.9, per_class).clip(0.5, 6.4),       # entropy
        rng.lognormal(3.5, 1.2, per_class).clip(1, 8000),     # file_size_kb
        rng.binomial(1, 0.02, per_class),                     # suspicious_ext_flag
        rng.poisson(0.4, per_class).clip(0, 3),               # suspicious_strings_count
        rng.poisson(0.2, per_class).clip(0, 2),               # crypto_api_hits
        np.zeros(per_class),                                  # shadow_copy_hits
        np.zeros(per_class),                                  # ransom_note_hits
        rng.uniform(0.0, 0.25, per_class),                    # pe_anomaly_score
        rng.normal(0.82, 0.12, per_class).clip(0.3, 1.0),     # printable_ratio
        rng.uniform(0.0, 0.08, per_class),                    # null_byte_ratio
    ])

    # Class 1: Suspicious files (obfuscated scripts, unknown packers, high-entropy configs)
    suspicious = np.column_stack([
        rng.normal(6.3, 0.6, per_class).clip(4.8, 7.5),
        rng.lognormal(4.0, 1.1, per_class).clip(2, 12000),
        rng.binomial(1, 0.35, per_class),
        rng.poisson(3.0, per_class).clip(1, 10),
        rng.poisson(1.8, per_class).clip(0, 6),
        rng.binomial(1, 0.15, per_class),
        rng.binomial(1, 0.10, per_class),
        rng.uniform(0.30, 0.68, per_class),
        rng.normal(0.55, 0.15, per_class).clip(0.15, 0.95),
        rng.uniform(0.03, 0.20, per_class),
    ])

    # Class 2: Ransomware-like behavior (high entropy, crypto APIs, shadow copy deletion, ransom note strings)
    ransomware = np.column_stack([
        rng.normal(7.55, 0.35, per_class).clip(6.6, 8.0),
        rng.lognormal(4.8, 1.0, per_class).clip(10, 15000),
        rng.binomial(1, 0.78, per_class),
        rng.poisson(7.5, per_class).clip(3, 25),
        rng.poisson(5.2, per_class).clip(2, 15),
        rng.poisson(2.1, per_class).clip(1, 8),
        rng.poisson(2.4, per_class).clip(1, 10),
        rng.uniform(0.65, 0.98, per_class),
        rng.normal(0.28, 0.12, per_class).clip(0.02, 0.65),
        rng.uniform(0.08, 0.35, per_class),
    ])

    X = np.vstack([benign, suspicious, ransomware])
    y = np.array([0] * per_class + [1] * per_class + [2] * per_class)

    idx = rng.permutation(len(y))
    return X[idx], y[idx]


def _build_models(seed: int = 42):
    return {
        "Random Forest": ("Ensemble Tree", RandomForestClassifier(n_estimators=120, max_depth=12, random_state=seed)),
        "Decision Tree": ("Decision Tree", DecisionTreeClassifier(max_depth=10, random_state=seed)),
        "Support Vector Machine": ("Kernel SVM (RBF)", SVC(C=2.0, kernel="rbf", probability=True, random_state=seed)),
        "XGBoost": ("Gradient Boosting", XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1, eval_metric="mlogloss", random_state=seed)),
        "Neural Network": ("Deep MLP (64-32)", MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=300, random_state=seed)),
    }


def _model_filename(model_name: str) -> str:
    safe = model_name.lower().replace(" ", "_")
    return os.path.join(ARTIFACTS_DIR, f"{safe}.joblib")


def train_all_models(n_samples: int = 1800, seed: int = 42):
    """Train all 5 ML/DL models, evaluate metrics, and persist artifacts."""
    X, y = generate_synthetic_dataset(n_samples=n_samples, seed=seed)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=seed)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    joblib.dump(scaler, os.path.join(ARTIFACTS_DIR, "scaler.joblib"))

    results = []
    for name, (algo_desc, clf) in _build_models(seed=seed).items():
        clf.fit(X_train_scaled, y_train)
        y_pred = clf.predict(X_test_scaled)

        acc = float(round(accuracy_score(y_test, y_pred) * 100, 2))
        prec = float(round(precision_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2))
        rec = float(round(recall_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2))
        f1 = float(round(f1_score(y_test, y_pred, average="weighted", zero_division=0) * 100, 2))
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1, 2]).tolist()

        joblib.dump(clf, _model_filename(name))
        results.append({
            "model_name": name,
            "algorithm": algo_desc,
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1_score": f1,
            "confusion_matrix": cm,
            "training_samples": len(X_train),
        })

    return results


def get_saved_models_status():
    scaler_ok = os.path.exists(os.path.join(ARTIFACTS_DIR, "scaler.joblib"))
    available = []
    for name in _build_models().keys():
        if os.path.exists(_model_filename(name)):
            available.append(name)
    return {"scaler_ready": scaler_ok, "available_models": available}


def predict_features(features_dict: dict, model_name: str = "Random Forest"):
    """Run inference using a trained ML model. Falls back to heuristic only if artifacts are missing."""
    scaler_path = os.path.join(ARTIFACTS_DIR, "scaler.joblib")
    model_path = _model_filename(model_name)

    vector = np.array([[float(features_dict.get(col, 0.0)) for col in FEATURE_NAMES]])

    if os.path.exists(scaler_path) and os.path.exists(model_path):
        scaler = joblib.load(scaler_path)
        clf = joblib.load(model_path)
        vec_scaled = scaler.transform(vector)
        pred_idx = int(clf.predict(vec_scaled)[0])
        if hasattr(clf, "predict_proba"):
            probs = clf.predict_proba(vec_scaled)[0]
            confidence = float(round(float(np.max(probs)) * 100, 2))
            prob_map = {CLASS_LABELS[i]: round(float(probs[i]) * 100, 2) for i in range(len(probs))}
        else:
            confidence = 88.0
            prob_map = {CLASS_LABELS[pred_idx]: 88.0}
        return {
            "status": CLASS_LABELS[pred_idx],
            "confidence_score": confidence,
            "probabilities": prob_map,
            "model_used": model_name,
            "prediction_source": "Trained ML Model",
        }

    # Heuristic fallback if model hasn't been trained yet
    entropy = float(features_dict.get("entropy", 0.0))
    sus_hits = float(features_dict.get("suspicious_strings_count", 0))
    crypto_hits = float(features_dict.get("crypto_api_hits", 0))
    shadow_hits = float(features_dict.get("shadow_copy_hits", 0))
    score = (entropy / 8.0) * 40 + min(sus_hits * 5, 25) + min(crypto_hits * 6, 20) + min(shadow_hits * 10, 15)
    if score >= 65:
        status = "Ransomware"
    elif score >= 38:
        status = "Suspicious"
    else:
        status = "Benign"
    return {
        "status": status,
        "confidence_score": round(min(99.0, max(55.0, score)), 2),
        "probabilities": {},
        "model_used": "Heuristic Fallback",
        "prediction_source": "Simulated / Heuristic Fallback",
    }
