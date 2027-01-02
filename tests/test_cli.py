"""End-to-end CLI contract: every subcommand an operator runs, on project-owned inputs, offline."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from keynonce_guard import cli

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    monkeypatch.setenv("KEYNONCE_DB_PATH", str(tmp_path / "db.sqlite"))
    monkeypatch.setenv("KNG_OFFLINE", "1")
    monkeypatch.setenv("AI_ENABLED", "false")
    monkeypatch.delenv("KNG_API_TOKEN", raising=False)

    def invoke(*argv: str | Path) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["keynonce-guard", *map(str, argv)])
        code = 0
        try:
            cli.main()
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            if isinstance(exc.code, str):
                print(exc.code)
        return code, capsys.readouterr().out

    return invoke


def test_source_scan_then_report_in_every_format(run, tmp_path: Path) -> None:
    code, out = run("scan", ROOT / "corpus/source/synthetic/kn003_fixed_nonce.py")
    assert code == 0
    result = json.loads(out)
    assert {f["rule_id"] for f in result["findings"]} >= {"KN003"}
    scan_id = result["summary"]["scan_id"]
    for fmt in ("json", "html", "sarif"):
        target = tmp_path / f"report.{fmt}"
        code, out = run("report", "--scan-id", scan_id, "--format", fmt, "--output", target)
        assert code == 0 and f"wrote {target}" in out
        assert target.stat().st_size > 0
    assert json.loads((tmp_path / "report.sarif").read_text())["version"] == "2.1.0"
    code, out = run("report", "--scan-id", scan_id, "--format", "json")
    assert json.loads(out)["scan"]["scan_id"] == scan_id


def test_report_for_unknown_scan_is_refused(run) -> None:
    code, _ = run("report", "--scan-id", "S-does-not-exist")
    assert code != 0


def test_demo_and_capture_scan(run, tmp_path: Path) -> None:
    code, out = run("demo", "--corpus", ROOT / "corpus/pcap", "--output-dir", tmp_path / "out")
    assert code == 0
    assert "vulnerable-system" in out and "hardened-system" in out
    assert len(list((tmp_path / "out").glob("*.html"))) == 2
    code, out = run("capture-scan", ROOT / "corpus/pcap/demo/vulnerable-system.zip", "--no-store")
    assert code == 0
    assert json.loads(out)["findings"]


def test_config_key_and_hunt_scans(run) -> None:
    weak = sorted((EXAMPLES / "configs/weak").iterdir())
    code, out = run("config-scan", *weak)
    assert code == 0 and json.loads(out)["findings"]

    keys = sorted((EXAMPLES / "keys").iterdir())
    code, out = run("key-scan", *keys, "--max-rotation-days", "365")
    assert code == 0
    assert {f["rule_id"] for f in json.loads(out)["findings"]} == {"KN006"}

    code, out = run("hunt-scan", EXAMPLES / "hunt/cloudtrail-burst.json",
                    "--baseline", EXAMPLES / "hunt/baseline.yaml")
    assert code == 0 and "hunt" in json.loads(out)


def test_key_scan_rejects_key_material(run, tmp_path: Path) -> None:
    bad = tmp_path / "inventory.yaml"
    bad.write_text("keys:\n  - id: k1\n    owner: a\n    purpose: encrypt\n"
                   "    key_material: AAAA\n", encoding="utf-8")
    code, out = run("key-scan", bad)
    assert code != 0
    assert "AAAA" not in out


def test_review_and_compare_errors_are_reported(run) -> None:
    code, out = run("review", "--finding", "F-missing", "--decision", "confirmed",
                    "--reviewer", "a", "--reason", "b")
    assert code != 0 and "F-missing" in out
    code, out = run("compare", "--baseline", "S-a", "--rescan", "S-b")
    assert code != 0


def test_evidence_checkpoint_round_trip(run, tmp_path: Path) -> None:
    run("scan", ROOT / "corpus/source/synthetic/kn001_hardcoded_key.py")
    keys = tmp_path / "keys"
    code, out = run("evidence-keygen", "--out", keys)
    assert code == 0
    private = keys / "evidence-signing.key"
    public = keys / "evidence-signing.pub"
    checkpoint = tmp_path / "checkpoint.json"
    code, out = run("evidence-checkpoint", "--key", private, "--out", checkpoint)
    assert code == 0 and checkpoint.is_file()
    code, out = run("evidence-verify", "--checkpoint", checkpoint, "--public-key", public)
    assert code == 0 and json.loads(out)["valid"] is True
    code, _ = run("evidence-verify", "--checkpoint", tmp_path / "missing.json",
                  "--public-key", public)
    assert code != 0


def test_probe_without_valid_scope_makes_no_connection(run, tmp_path: Path) -> None:
    scope = tmp_path / "scope.yaml"
    scope.write_text("targets: []\n", encoding="utf-8")
    code, out = run("probe", "--scope", scope, "--target", "127.0.0.1:443")
    assert code != 0 or "Không có kết nối" in out
    code, out = run("probe", "--scope", scope, "--target", "no-port")
    assert code != 0


def test_serve_refuses_public_bind_without_token(run, monkeypatch: pytest.MonkeyPatch) -> None:
    import uvicorn

    calls: list[tuple] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.append((a, k)))
    code, _ = run("serve", "--host", "0.0.0.0")
    assert code != 0 and not calls
    code, _ = run("serve", "--host", "127.0.0.1", "--port", "8123")
    assert code == 0 and calls[0][1] == {"host": "127.0.0.1", "port": 8123}


def test_audit_and_ai_harness(run) -> None:
    code, _ = run("audit", "--limit", "5")
    assert code == 0
    code, out = run("ai-harness")
    assert code == 0 and json.loads(out)
