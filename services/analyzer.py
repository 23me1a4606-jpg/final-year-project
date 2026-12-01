import hashlib
import math
import os
import re
from collections import Counter
from ml_models.ml_engine import predict_features

SUSPICIOUS_EXTENSIONS = {
    ".enc", ".locked", ".crypt", ".ransom", ".lockbit", ".wannacry",
    ".cerber", ".ryuk", ".exe", ".dll", ".ps1", ".bat", ".vbs", ".scr",
}

CRYPTO_PATTERNS = [
    b"cryptencrypt", b"bcryptencrypt", b"aes_set_encrypt_key",
    b"evp_encryptinit", b"rsa_public_encrypt", b"chacha20",
    b"fernet", b"crypto.cipher", b"rijndael",
]

SHADOW_COPY_PATTERNS = [
    b"vssadmin", b"delete shadows", b"wbadmin", b"shadowcopy",
    b"bcdedit", b"recoveryenabled no", b"wmic shadowcopy",
]

RANSOM_NOTE_PATTERNS = [
    b"your files have been encrypted", b"decrypt", b"bitcoin",
    b"tor browser", b"ransom", b"private key", b"readme_to_decrypt",
    b"pay within", b"monero",
]


def compute_sha256(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()


def compute_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def analyze_file_bytes(filename: str, file_bytes: bytes, active_model: str = "Random Forest") -> dict:
    """Perform safe static analysis on uploaded file bytes without ever executing the file."""
    sha256 = compute_sha256(file_bytes)
    file_size = len(file_bytes)
    ext = os.path.splitext(filename)[1].lower()
    entropy = compute_shannon_entropy(file_bytes)

    lower_bytes = file_bytes.lower()
    crypto_hits = sum(1 for p in CRYPTO_PATTERNS if p in lower_bytes)
    shadow_hits = sum(1 for p in SHADOW_COPY_PATTERNS if p in lower_bytes)
    ransom_hits = sum(1 for p in RANSOM_NOTE_PATTERNS if p in lower_bytes)

    # Count printable ASCII & null bytes
    if file_size > 0:
        printable_count = sum(1 for b in file_bytes if 32 <= b <= 126 or b in (9, 10, 13))
        null_count = file_bytes.count(0)
        printable_ratio = round(printable_count / file_size, 4)
        null_byte_ratio = round(null_count / file_size, 4)
    else:
        printable_ratio = 1.0
        null_byte_ratio = 0.0

    suspicious_ext_flag = 1 if ext in SUSPICIOUS_EXTENSIONS else 0
    is_pe = file_bytes[:2] == b"MZ"
    pe_anomaly = bool(is_pe and (entropy > 6.8 or ext not in {".exe", ".dll", ".sys", ".scr"}))
    pe_anomaly_score = 0.85 if pe_anomaly else (0.35 if is_pe else 0.05)
    if ext in {".enc", ".locked", ".crypt", ".ransom"} and entropy > 6.5:
        pe_anomaly_score = max(pe_anomaly_score, 0.9)

    suspicious_strings_count = crypto_hits + shadow_hits + ransom_hits

    indicators = []
    if entropy >= 7.0:
        indicators.append(f"High Shannon entropy ({entropy:.2f}/8.0) suggesting encryption or packing")
    elif entropy >= 6.0:
        indicators.append(f"Elevated entropy ({entropy:.2f}/8.0)")
    if suspicious_ext_flag:
        indicators.append(f"High-risk file extension ({ext})")
    if crypto_hits > 0:
        indicators.append(f"Detected {crypto_hits} cryptographic API/cipher reference(s)")
    if shadow_hits > 0:
        indicators.append(f"Detected {shadow_hits} volume shadow copy / recovery tampering string(s)")
    if ransom_hits > 0:
        indicators.append(f"Detected {ransom_hits} extortion / ransom note keyword(s)")
    if pe_anomaly:
        indicators.append("PE header anomaly or extension mismatch detected")
    if not indicators:
        indicators.append("No malicious static behavioral indicators found")

    features = {
        "entropy": entropy,
        "file_size_kb": round(file_size / 1024.0, 3),
        "suspicious_ext_flag": suspicious_ext_flag,
        "suspicious_strings_count": suspicious_strings_count,
        "crypto_api_hits": crypto_hits,
        "shadow_copy_hits": shadow_hits,
        "ransom_note_hits": ransom_hits,
        "pe_anomaly_score": pe_anomaly_score,
        "printable_ratio": printable_ratio,
        "null_byte_ratio": null_byte_ratio,
    }

    prediction = predict_features(features, model_name=active_model)
    status = prediction["status"]

    if status == "Ransomware":
        risk_level = "Critical" if prediction["confidence_score"] >= 85 else "High"
        threat_type = "File-Encrypting Ransomware Behavior"
    elif status == "Suspicious":
        risk_level = "Medium"
        threat_type = "Obfuscated / Anomalous Artifact"
    else:
        risk_level = "Low"
        threat_type = "Benign"

    behavior_score = round(
        min(100.0, (entropy / 8.0) * 35 + suspicious_strings_count * 9 + pe_anomaly_score * 25 + suspicious_ext_flag * 15),
        2,
    )

    return {
        "sha256_hash": sha256,
        "file_size": file_size,
        "file_extension": ext or "none",
        "entropy": entropy,
        "suspicious_strings_count": suspicious_strings_count,
        "indicators": indicators,
        "pe_header_anomaly": pe_anomaly,
        "behavior_score": behavior_score,
        "features": features,
        "status": status,
        "threat_type": threat_type,
        "risk_level": risk_level,
        "confidence_score": prediction["confidence_score"],
        "probabilities": prediction.get("probabilities", {}),
        "model_used": prediction["model_used"],
        "prediction_source": prediction["prediction_source"],
    }
