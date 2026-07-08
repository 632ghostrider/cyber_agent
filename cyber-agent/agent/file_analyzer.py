import os
import re
import zipfile
import tarfile
import hashlib
import mimetypes
from pathlib import Path
from datetime import datetime

from config import ALLOWED_EXTENSIONS, MAX_UPLOAD_SIZE_MB, STORAGE_PATH


SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "AWS Secret Key": r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z\/+]{40}['\"]",
    "Private Key": r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----",
    "GitHub Token": r"(?:ghp|gho|ghu|ghs|ghr)_[0-9a-zA-Z]{36}",
    "Generic API Key": r"(?i)(?:api[_-]?key|apikey|secret[_-]?key|secretkey)['\"\s]*[:=]\s*['\"][0-9a-zA-Z_\-]{16,}['\"]",
    "Password": r"(?i)(?:password|passwd|pwd)['\"\s]*[:=]\s*['\"][^'\"]{8,}['\"]",
    "JWT Token": r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}",
    "Slack Token": r"xox[baprs]-[0-9a-zA-Z-]{10,}",
    "Google Service Account": r"\"private_key_id\":\s*\"[a-f0-9]{32}\"",
}


def classify_file(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    for category, exts in ALLOWED_EXTENSIONS.items():
        if ext in exts:
            return category
    return "unknown"


def validate_upload(file_bytes: bytes, filename: str) -> dict:
    result = {"valid": True, "warnings": [], "category": "unknown"}
    size_mb = len(file_bytes) / (1024 * 1024)
    if size_mb > MAX_UPLOAD_SIZE_MB:
        return {
            "valid": False,
            "warnings": [f"File exceeds {MAX_UPLOAD_SIZE_MB}MB limit ({size_mb:.1f}MB)"],
            "category": "unknown",
        }
    ext = Path(filename).suffix.lower()
    result["category"] = classify_file(filename)
    canary = detect_canary(file_bytes)
    if canary:
        result["warnings"].append(f"Potential malware signature detected: {canary}")
    secrets = scan_for_secrets(file_bytes)
    if secrets:
        result["warnings"].append(f"Found {len(secrets)} potential secret(s) in file")
        result["secrets"] = secrets
    result["size_bytes"] = len(file_bytes)
    result["hash_sha256"] = hashlib.sha256(file_bytes).hexdigest()
    result["hash_md5"] = hashlib.md5(file_bytes).hexdigest()
    return result


def detect_canary(data: bytes) -> str | None:
    patterns = [
        (rb"This program cannot be run in DOS mode", "PE executable"),
        (rb"\x7fELF", "ELF binary"),
        (rb"\x50\x4b\x03\x04", "ZIP archive"),
        (rb"%PDF", "PDF document"),
        (rb"MZ", "DOS/PE executable"),
    ]
    for pattern, label in patterns:
        if pattern == rb"MZ":
            if data[:2] == pattern:
                return label
        elif data[:len(pattern)] == pattern or pattern in data[:256]:
            return label
    return None


def scan_for_secrets(data: bytes) -> list[dict]:
    found = []
    text = data.decode("utf-8", errors="replace")
    for name, pattern in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, text):
            found.append({
                "type": name,
                "match": match.group()[:40] + "..." if len(match.group()) > 40 else match.group(),
                "position": match.start(),
            })
    return found


def safe_extract(archive_path: str, dest_dir: str) -> list[str]:
    extracted = []
    os.makedirs(dest_dir, exist_ok=True)
    ext = Path(archive_path).suffix.lower()
    try:
        if ext == ".zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    if info.filename.startswith("/") or ".." in info.filename:
                        continue
                    zf.extract(info, dest_dir)
                    extracted.append(info.filename)
        elif ext in (".tar", ".gz", ".bz2", ".xz"):
            mode = "r:*"
            dest_resolved = os.path.realpath(dest_dir)
            with tarfile.open(archive_path, mode) as tf:
                for member in tf.getmembers():
                    member_path = os.path.realpath(
                        os.path.join(dest_dir, member.name)
                    )
                    if not member_path.startswith(dest_resolved + os.sep):
                        continue
                    tf.extract(member, dest_dir)
                    extracted.append(member.name)
    except Exception as e:
        extracted.append(f"[error] {e}")
    return extracted


def save_upload(file_bytes: bytes, original_name: str) -> dict:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = f"{ts}_{hashlib.md5(file_bytes).hexdigest()[:8]}_{original_name}"
    dest = os.path.join(STORAGE_PATH, safe_name)
    os.makedirs(STORAGE_PATH, exist_ok=True)
    with open(dest, "wb") as f:
        f.write(file_bytes)
    info = validate_upload(file_bytes, original_name)
    info["stored_path"] = dest
    info["stored_name"] = safe_name
    info["original_name"] = original_name
    return info
