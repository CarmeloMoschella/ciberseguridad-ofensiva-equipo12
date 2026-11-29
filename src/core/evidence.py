import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

EVIDENCE_ROOT = Path(__file__).resolve().parents[2] / "evidence"

_SENSITIVE = re.compile(
    r"(?i)(password|passwd|pass|token|user_token|cookie|set-cookie|authorization|phpsessid)(\s*[=:]\s*|\"\s*:\s*\")([^&;\s\"]+)"
)


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def sanitize(text):
    return _SENSITIVE.sub(lambda m: m.group(1) + m.group(2) + "[REDACTADO]", text)


def record(module, test, target, owasp, cwe, attack, vulnerable, request, response_body, notes="", root=None):
    root = Path(root) if root else EVIDENCE_ROOT
    stamp = utc_now()
    body = response_body if isinstance(response_body, str) else response_body.decode("utf-8", "replace")
    entry = {
        "timestamp_utc": stamp,
        "module": module,
        "test": test,
        "target": target,
        "owasp": owasp,
        "cwe": cwe,
        "attack": attack,
        "vulnerable": bool(vulnerable),
        "request": sanitize(request),
        "response_excerpt": sanitize(body[:500]),
        "response_sha256": sha256_hex(body),
        "notes": notes,
    }
    out_dir = root / module
    out_dir.mkdir(parents=True, exist_ok=True)
    name = stamp.replace(":", "") + "-" + test + ".json"
    path = out_dir / name
    path.write_text(json.dumps(entry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    entry["file"] = str(path)
    entry["file_sha256"] = sha256_hex(path.read_bytes())
    return entry
