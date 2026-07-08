import re
import subprocess
import json
import base64
import binascii
from pathlib import Path


def analyze_code(filepath: str, language: str = None) -> dict:
    path = Path(filepath)
    if not path.exists():
        return {"error": "File not found"}
    content = path.read_text(encoding="utf-8", errors="replace")
    results = {
        "file": filepath,
        "language": language or path.suffix,
        "lines": len(content.splitlines()),
        "size_bytes": len(content),
        "findings": [],
        "secrets": [],
        "complex_functions": [],
    }
    secret_patterns = {
        "API Key": r"(?i)(?:api[_-]?key|apikey)['\"\s]*[:=]\s*['\"][0-9a-zA-Z_\-]{16,}['\"]",
        "Password": r"(?i)(?:password|passwd)['\"\s]*[:=]\s*['\"][^'\"]{8,}['\"]",
        "Token": r"(?i)(?:token|secret)['\"\s]*[:=]\s*['\"][0-9a-zA-Z_\-]{20,}['\"]",
    }
    for name, pat in secret_patterns.items():
        for m in re.finditer(pat, content):
            results["secrets"].append({
                "type": name,
                "line": content[: m.start()].count("\n") + 1,
                "match": m.group()[:50],
            })
    vuln_patterns = {
        "eval/exec usage": r"\b(eval|exec|system|popen|subprocess\.call)\s*\(",
        "SQL injection risk": r"(?i)(SELECT|INSERT|UPDATE|DELETE).*[\"']\s*\+\s*",
        "Command injection": r"(?i)(os\.system|subprocess\.Popen|exec\s*\().*[\"']\s*\+",
        "Path traversal": r"(?i)(open|read|write|file_get_contents)\s*\(.*\+\s*.*input",
        "Hardcoded crypto key": r"(?i)(aes_key|secret_key|private_key|encryption_key)\s*=\s*['\"][0-9a-zA-Z+/=]{16,}['\"]",
        "Insecure deserialization": r"\b(pickle\.loads|eval\s*\(|yaml\.load\s*\()",
        "XSS": r"(?i)(innerHTML|outerHTML|document\.write)\s*=.*(?:req|param|input|get)",
    }
    for name, pat in vuln_patterns.items():
        for m in re.finditer(pat, content):
            line_no = content[: m.start()].count("\n") + 1
            results["findings"].append({
                "type": "vulnerability",
                "severity": "high",
                "title": name,
                "line": line_no,
                "snippet": content.splitlines()[line_no - 1].strip()[:100],
            })
    func_pattern = r"(?:def|function|async\s+def)\s+(\w+)\s*\([^)]*\)\s*(?:->\s*\w+)?\s*:"
    for m in re.finditer(func_pattern, content):
        start = m.start()
        body_start = content.find(":", start) + 1
        lines = content[body_start:].splitlines()
        body_lines = 0
        for line in lines:
            if line and not line[0].isspace():
                break
            body_lines += 1
        if body_lines > 30:
            results["complex_functions"].append({
                "name": m.group(1),
                "line": content[:start].count("\n") + 1,
                "body_lines": body_lines,
            })
    return results


def analyze_log(filepath: str) -> dict:
    path = Path(filepath)
    if not path.exists():
        return {"error": "File not found"}
    content = path.read_text(encoding="utf-8", errors="replace")
    results = {
        "file": filepath,
        "total_lines": len(content.splitlines()),
        "size_bytes": len(content),
        "anomalies": [],
        "auth_events": [],
        "error_events": [],
        "ip_addresses": set(),
        "timeline": {"earliest": None, "latest": None},
    }
    ip_pat = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    results["ip_addresses"] = set(re.findall(ip_pat, content))
    error_keywords = ["error", "failed", "failure", "denied", "rejected", "timeout"]
    auth_keywords = ["login", "auth", "authenticate", "ssh", "sudo", "su "]
    for i, line in enumerate(content.splitlines(), 1):
        lower = line.lower()
        for kw in error_keywords:
            if kw in lower:
                results["error_events"].append({"line": i, "text": line[:150]})
                break
        for kw in auth_keywords:
            if kw in lower:
                results["auth_events"].append({"line": i, "text": line[:150]})
                break
    failed_login_pat = r"(?i)(failed|invalid).*(password|login|auth)"
    for i, line in enumerate(content.splitlines(), 1):
        if re.search(failed_login_pat, line):
            results["anomalies"].append({
                "type": "failed_login",
                "line": i,
                "text": line[:150],
            })
    brute_force_pat = r"(?i)(brute|爆破|multiple).*(login|auth|attempt)|(many|multiple).*(failed).*(login)"
    for i, line in enumerate(content.splitlines(), 1):
        if re.search(brute_force_pat, line):
            results["anomalies"].append({
                "type": "possible_bruteforce",
                "line": i,
                "text": line[:150],
            })
    return results


def analyze_pcap_text(pcap_path: str) -> dict:
    path = Path(pcap_path)
    if not path.exists():
        return {"error": "File not found"}
    results = {
        "file": pcap_path,
        "size_bytes": path.stat().st_size,
        "analysis": [],
    }
    try:
        result = subprocess.run(
            ["tcpdump", "-n", "-r", str(pcap_path), "-c", "100"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            lines = result.stdout.strip().splitlines()
            results["packet_count"] = len(lines)
            results["samples"] = lines[:50]
            ips = set()
            ports = set()
            protos = set()
            for line in lines:
                ip_matches = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
                ips.update(ip_matches)
                port_matches = re.findall(r"\.(\d{2,5})[>: ]", line)
                ports.update(port_matches)
                for p in ["TCP", "UDP", "ICMP", "HTTP", "DNS", "HTTPS", "SSH"]:
                    if p in line:
                        protos.add(p)
            results["unique_ips"] = list(ips)
            results["ports_seen"] = list(ports)
            results["protocols"] = list(protos)
        else:
            results["error"] = f"tcpdump failed: {result.stderr[:200]}"
    except FileNotFoundError:
        results["error"] = "tcpdump not found on system"
    except subprocess.TimeoutExpired:
        results["error"] = "tcpdump timed out"
    return results


def decode_data(encoded: str) -> dict:
    results = {"attempts": [], "decoded": None}
    if re.match(r'^[A-Za-z0-9+/=]+$', encoded):
        try:
            decoded = base64.b64decode(encoded).decode("utf-8", errors="replace")
            results["decoded"] = decoded
            results["attempts"].append({"method": "base64", "success": True})
            return results
        except Exception:
            results["attempts"].append({"method": "base64", "success": False})
    if re.match(r'^[0-9a-fA-F]+$', encoded):
        try:
            decoded = bytes.fromhex(encoded).decode("utf-8", errors="replace")
            results["decoded"] = decoded
            results["attempts"].append({"method": "hex", "success": True})
            return results
        except Exception:
            results["attempts"].append({"method": "hex", "success": False})
    try:
        decoded = base64.b64decode(encoded + "==").decode("utf-8", errors="replace")
        results["decoded"] = decoded
        results["attempts"].append({"method": "base64 (padded)", "success": True})
        return results
    except Exception:
        pass
    try:
        decoded = binascii.unhexlify(encoded).decode("utf-8", errors="replace")
        results["decoded"] = decoded
        results["attempts"].append({"method": "hex (unhexlify)", "success": True})
        return results
    except Exception:
        results["attempts"].append({"method": "hex (unhexlify)", "success": False})
    for enc_name, encoder in [("rot13", str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
    ))]:
        try:
            decoded = encoded.translate(encoder)
            if any(c.isalpha() for c in decoded):
                results["decoded"] = decoded
                results["attempts"].append({"method": enc_name, "success": True})
                return results
        except Exception:
            pass
    return results


def extract_iocs(text: str) -> dict:
    return {
        "ipv4": list(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))),
        "ipv6": list(set(re.findall(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b", text))),
        "domains": list(set(re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text))),
        "urls": list(set(re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text))),
        "emails": list(set(re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", text))),
        "hashes_md5": list(set(re.findall(r"\b[0-9a-fA-F]{32}\b", text))),
        "hashes_sha1": list(set(re.findall(r"\b[0-9a-fA-F]{40}\b", text))),
        "hashes_sha256": list(set(re.findall(r"\b[0-9a-fA-F]{64}\b", text))),
        "cves": list(set(re.findall(r"CVE-\d{4}-\d{4,}", text, re.IGNORECASE))),
    }
