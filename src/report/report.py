"""Consolidacion de la evidencia generada por los demas modulos (solo lectura local)."""
import json
from collections import Counter
from pathlib import Path

from src.core.evidence import EVIDENCE_ROOT, utc_now

NAME = "report"
DESCRIPTION = "Consolidacion de evidencia en informe"
REPORT_FILE = "report.json"


def load_evidence(evidence_dir=None):
    """Lee evidence/<modulo>/*.json. Ignora archivos ilegibles o invalidos."""
    root = Path(evidence_dir) if evidence_dir else EVIDENCE_ROOT
    entries = []
    if not root.is_dir():
        return entries
    for path in sorted(root.glob("*/*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            entries.append(data)
    entries.sort(key=lambda e: (str(e.get("timestamp_utc", "")), str(e.get("module", "")), str(e.get("test", ""))))
    return entries


def summarize(entries):
    findings = [
        {
            "module": e.get("module"),
            "test": e.get("test"),
            "owasp": e.get("owasp"),
            "cwe": e.get("cwe"),
            "attack": e.get("attack"),
            "vulnerable": bool(e.get("vulnerable")),
            "timestamp_utc": e.get("timestamp_utc"),
        }
        for e in entries
    ]
    by_module = Counter(str(f["module"]) for f in findings)
    by_owasp = Counter(str(f["owasp"]) for f in findings)
    return {
        "generated_utc": utc_now(),
        "total": len(findings),
        "vulnerable": sum(1 for f in findings if f["vulnerable"]),
        "by_module": dict(sorted(by_module.items())),
        "by_owasp": dict(sorted(by_owasp.items())),
        "findings": findings,
    }


def format_text(summary):
    if not summary.get("total"):
        return "Informe de evidencia: sin evidencia"
    lines = [
        "Informe de evidencia",
        "Total de hallazgos: %d" % summary["total"],
        "Vulnerables: %d" % summary["vulnerable"],
        "Por modulo:",
    ]
    lines += ["  %s: %d" % (k, v) for k, v in summary["by_module"].items()]
    lines.append("Por OWASP:")
    lines += ["  %s: %d" % (k, v) for k, v in summary["by_owasp"].items()]
    lines.append("Hallazgos:")
    for f in summary["findings"]:
        mark = "VULNERABLE" if f["vulnerable"] else "ok"
        lines.append("  [%s] %s/%s owasp=%s cwe=%s attack=%s" % (mark, f["module"], f["test"], f["owasp"], f["cwe"], f["attack"]))
    return "\n".join(lines)


def run(options=None, evidence_dir=None, out_dir=None):
    evidence_dir = evidence_dir or getattr(options, "evidence_dir", None)
    out_dir = out_dir or getattr(options, "out_dir", None)
    try:
        entries = load_evidence(evidence_dir)
        summary = summarize(entries)
        if entries:
            out = Path(out_dir) if out_dir else (Path(evidence_dir) if evidence_dir else EVIDENCE_ROOT)
            out.mkdir(parents=True, exist_ok=True)
            (out / REPORT_FILE).write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(format_text(summary))
        return summary
    except Exception as exc:  # el reporte nunca debe propagar excepciones
        print("Informe de evidencia: sin evidencia (error: %s)" % exc)
        return None
