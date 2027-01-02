"""Run every measurement that needs nothing beyond this repository, into docs/evidence.

    python scripts/run_evaluations.py

Capture and hunting detectors against their labelled cases, version-aware CVE applicability, the
random-number experiment (rules, SP 800-90B statistics, and models trained here when scikit-learn
is installed), the checks on the optional language-model explanation, and the verdicts with a
source of evidence removed. The measurements that need outside data have their own scripts:
`ml/` (CVE records), `evaluate_hunt_flaws.py` (flaws.cloud).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

from keynonce_guard.ai_harness import run_ai_contract_harness
from keynonce_guard.bundle import BundleService
from keynonce_guard.capture.evaluate import evaluate_captures
from keynonce_guard.config import Settings
from keynonce_guard.deps.evaluate import evaluate_dependencies
from keynonce_guard.hunt.evaluate import evaluate_hunt
from keynonce_guard.review import compare_scans
from keynonce_guard.rng.evaluate import evaluate_rng
from keynonce_guard.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]


def retest() -> dict:
    """E7: the demonstration system before and after its weaknesses were repaired."""
    with tempfile.TemporaryDirectory() as tmp:
        settings = replace(Settings.from_env(), db_path=Path(tmp) / "db.sqlite",
                           ai_enabled=False, offline=True)
        store = EvidenceStore(settings.db_path)
        service = BundleService(settings, store)
        scans = {}
        for name in ("vulnerable", "hardened"):
            path = ROOT / "corpus" / "pcap" / "demo" / f"{name}-system.zip"
            scans[name] = service.scan_uploads([(path.name, path.read_bytes())])
        diff = compare_scans(store, *(s.parts["capture"]["scan_id"] for s in scans.values()))
    return {"findings": {n: len(s.findings) for n, s in scans.items()},
            "after_repair": diff["summary"],
            "reading": "A finding is counted as fixed only when the later capture could have shown "
                       "it again; otherwise it is reported as not re-checked."}


def main() -> None:
    corpus, out = ROOT / "corpus", ROOT / "docs" / "evidence"
    runs = {
        "capture-evaluation": lambda: evaluate_captures(corpus / "pcap"),
        "hunt-evaluation": lambda: evaluate_hunt(corpus / "hunt"),
        "deps-evaluation": lambda: evaluate_dependencies(corpus / "deps"),
        "rng-evaluation": lambda: evaluate_rng(8, None),
        "ai-harness-report": run_ai_contract_harness,
        "remediation-retest": retest,
    }
    for name, run in runs.items():
        result = run()
        (out / f"{name}.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                                          encoding="utf-8")
        print("wrote", name)
    subprocess.run([sys.executable, str(ROOT / "scripts" / "evaluate_observability.py"), "--out",
                    str(out / "observability.json")], check=True)


if __name__ == "__main__":
    main()
