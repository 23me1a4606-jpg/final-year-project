import os
import time
import joblib
import numpy as np
from sklearn.linear_model import SGDClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, log_loss
from ml_models.ml_engine import generate_synthetic_dataset

FL_STATE_PATH = os.path.join(os.path.dirname(__file__), "global_fl_state.joblib")

DEFAULT_CLIENTS = [
    {"client_id": "fl-node-fintech", "organization_name": "FinTech Corp SOC", "region": "US-East", "dataset_size": 420},
    {"client_id": "fl-node-cloudops", "organization_name": "CloudOps Labs", "region": "EU-West", "dataset_size": 380},
    {"client_id": "fl-node-medsec", "organization_name": "MedSecure Health", "region": "US-West", "dataset_size": 340},
    {"client_id": "fl-node-govcloud", "organization_name": "GovCloud Defense", "region": "AP-South", "dataset_size": 460},
    {"client_id": "fl-node-devsec", "organization_name": "DevSecOps Hub", "region": "EU-Central", "dataset_size": 400},
]


def _init_global_state():
    """Initialize partitioned private client datasets and global validation set.
    Raw client datasets remain strictly local to each client partition and are never shared."""
    X_all, y_all = generate_synthetic_dataset(n_samples=2400, seed=101)
    # Reserve last 400 samples as global evaluation benchmark
    X_val, y_val = X_all[-400:], y_all[-400:]
    X_pool, y_pool = X_all[:-400], y_all[:-400]

    scaler = StandardScaler()
    scaler.fit(X_pool)
    X_pool_s = scaler.transform(X_pool)
    X_val_s = scaler.transform(X_val)

    # Partition private data across 5 clients (non-overlapping)
    client_partitions = {}
    offset = 0
    for idx, c in enumerate(DEFAULT_CLIENTS):
        size = c["dataset_size"]
        client_partitions[c["client_id"]] = {
            "X": X_pool_s[offset:offset + size],
            "y": y_pool[offset:offset + size],
        }
        offset += size

    # Initialize global linear-logistic model weights (3 classes x 10 features)
    n_classes = 3
    n_features = X_pool_s.shape[1]
    global_coef = np.zeros((n_classes, n_features), dtype=np.float64)
    global_intercept = np.zeros(n_classes, dtype=np.float64)

    state = {
        "round": 0,
        "global_coef": global_coef,
        "global_intercept": global_intercept,
        "client_partitions": client_partitions,
        "X_val": X_val_s,
        "y_val": y_val,
    }
    joblib.dump(state, FL_STATE_PATH)
    return state


def _load_state():
    if not os.path.exists(FL_STATE_PATH):
        return _init_global_state()
    return joblib.load(FL_STATE_PATH)


def reset_federated_state():
    if os.path.exists(FL_STATE_PATH):
        os.remove(FL_STATE_PATH)
    return _init_global_state()


def run_federated_round(active_client_ids=None, local_epochs: int = 3):
    """Execute one genuine FedAvg round across participating clients without sharing raw data."""
    t0 = time.perf_counter()
    state = _load_state()
    state["round"] += 1
    current_round = state["round"]

    partitions = state["client_partitions"]
    if active_client_ids is None:
        active_client_ids = list(partitions.keys())

    client_updates = []
    client_metrics = []
    total_samples = 0

    for cid in active_client_ids:
        if cid not in partitions:
            continue
        part = partitions[cid]
        X_local, y_local = part["X"], part["y"]
        n_k = len(y_local)

        # Initialize local model with current global parameters
        local_clf = SGDClassifier(
            loss="log_loss",
            alpha=0.001,
            learning_rate="optimal",
            random_state=42 + current_round,
            warm_start=True,
        )
        # Bootstrap attributes via 1-step partial_fit, then overwrite weights with global weights
        local_clf.partial_fit(X_local[:10], y_local[:10], classes=np.array([0, 1, 2]))
        if current_round > 1:
            local_clf.coef_ = state["global_coef"].copy()
            local_clf.intercept_ = state["global_intercept"].copy()

        # Local private training for E epochs
        for _ in range(local_epochs):
            local_clf.partial_fit(X_local, y_local)

        local_preds = local_clf.predict(X_local)
        local_probs = local_clf.predict_proba(X_local)
        local_acc = float(round(accuracy_score(y_local, local_preds) * 100, 2))
        local_lss = float(round(log_loss(y_local, local_probs, labels=[0, 1, 2]), 4))

        client_updates.append((n_k, local_clf.coef_.copy(), local_clf.intercept_.copy()))
        client_metrics.append({
            "client_id": cid,
            "local_accuracy": local_acc,
            "local_loss": local_lss,
            "dataset_size": n_k,
        })
        total_samples += n_k

    # Federated Averaging (FedAvg): weighted average of model parameters only
    new_coef = np.zeros_like(state["global_coef"])
    new_intercept = np.zeros_like(state["global_intercept"])
    for n_k, c_coef, c_int in client_updates:
        weight = n_k / max(total_samples, 1)
        new_coef += weight * c_coef
        new_intercept += weight * c_int

    state["global_coef"] = new_coef
    state["global_intercept"] = new_intercept

    # Evaluate aggregated global model on global validation set
    eval_clf = SGDClassifier(loss="log_loss")
    eval_clf.partial_fit(state["X_val"][:10], state["y_val"][:10], classes=np.array([0, 1, 2]))
    eval_clf.coef_ = new_coef
    eval_clf.intercept_ = new_intercept

    val_preds = eval_clf.predict(state["X_val"])
    val_probs = eval_clf.predict_proba(state["X_val"])
    global_acc = float(round(accuracy_score(state["y_val"], val_preds) * 100, 2))
    global_lss = float(round(log_loss(state["y_val"], val_probs, labels=[0, 1, 2]), 4))
    avg_local_acc = float(round(np.mean([m["local_accuracy"] for m in client_metrics]), 2))

    joblib.dump(state, FL_STATE_PATH)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    return {
        "round_number": current_round,
        "participating_clients": len(client_metrics),
        "global_accuracy": global_acc,
        "global_loss": global_lss,
        "avg_local_accuracy": avg_local_acc,
        "aggregation_method": "FedAvg",
        "duration_ms": duration_ms,
        "client_metrics": client_metrics,
    }
