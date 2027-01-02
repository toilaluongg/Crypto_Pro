from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ai_harness import run_ai_contract_harness
from .analyzer import CryptoAnalyzer
from .config import Settings
from .js.analyzer import JsAnalyzer
from .metrics import compute_metrics
from .service import ScanService
from .storage import EvidenceStore


def evaluate_corpus(path: Path) -> dict:
    analyzer = CryptoAnalyzer()
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    tp = fp = fn = tn = 0
    cases = []
    projects: dict[str, list] = {}
    for case in manifest["cases"]:
        source_path = path / case["path"]
        if project := case.get("project"):  # JavaScript: the files of a project are read together
            if project not in projects:
                files = [(c["path"], (path / c["path"]).read_text(encoding="utf-8"))
                         for c in manifest["cases"] if c.get("project") == project]
                projects[project] = JsAnalyzer().analyze(files, "eval", 2_000_000).findings
            findings = [f for f in projects[project] if f.location.path == case["path"]]
        else:
            findings = analyzer.analyze(source_path.read_text(encoding="utf-8"), case["path"],
                                        "eval")
        observed = {item.rule_id for item in findings}
        expected = set(case["expected_rules"])
        case_tp = len(observed & expected)
        case_fp = len(observed - expected)
        case_fn = len(expected - observed)
        tp += case_tp
        fp += case_fp
        fn += case_fn
        if not expected and not observed:
            tn += 1
        cases.append(
            {
                "case_id": case["case_id"],
                "expected": sorted(expected),
                "observed": sorted(observed),
                "passed": observed == expected,
            }
        )
    by_split: dict[str, list[dict]] = {}
    for case, row in zip(manifest["cases"], cases, strict=True):
        by_split.setdefault(case.get("split", "all"), []).append(row)
    metrics = compute_metrics(cases)
    return {
        "cases": cases,
        "metrics": metrics,
        "metrics_by_split": {k: compute_metrics(v) for k, v in sorted(by_split.items())},
    }


def main() -> int | None:
    parser = argparse.ArgumentParser(prog="keynonce-guard")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("path", type=Path)
    evaluate = sub.add_parser("evaluate")
    evaluate.add_argument("--corpus", type=Path, required=True)
    sub.add_parser("ai-harness")
    capture_scan = sub.add_parser("capture-scan", help="Scan pcap/pcapng files (or a ZIP)")
    capture_scan.add_argument("paths", type=Path, nargs="+")
    capture_scan.add_argument("--keylog", type=Path, action="append", default=[])
    capture_scan.add_argument("--topology", type=Path)
    capture_scan.add_argument("--no-store", action="store_true")
    capture_eval = sub.add_parser("evaluate-captures")
    capture_eval.add_argument("--corpus", type=Path, required=True)
    report = sub.add_parser("report", help="Export a deterministic report for a stored scan")
    report.add_argument("--scan-id", required=True)
    report.add_argument("--format", choices=("json", "html", "sarif"), default="html")
    report.add_argument("--output", type=Path, help="file to write (default: stdout)")
    serve = sub.add_parser("serve", help="Run the web UI/API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    demo = sub.add_parser("demo", help="Scan the bundled demo captures and write HTML reports")
    demo.add_argument("--corpus", type=Path, default=Path("corpus/pcap"))
    demo.add_argument("--output-dir", type=Path, default=Path("reports"))
    intel_sync = sub.add_parser(
        "intel-sync", help="Import CVE/ATT&CK facts from primary sources into the snapshot")
    intel_sync.add_argument("--nvd", action="store_true",
                            help="also query NVD CVE API 2.0 (CVSS + CPE ranges)")
    probe = sub.add_parser("probe", help="Read-only TLS/SSH probe of targets listed in a scope file")
    probe.add_argument("--scope", type=Path, required=True, help="scope.yaml (deny by default)")
    probe.add_argument("--target", action="append", default=[],
                       help="host:port subset of the scope (default: every scope target)")
    probe.add_argument("--save-captures", type=Path,
                       help="directory to write the probe pcapng evidence files")
    probe.add_argument("--report", choices=("json", "html", "sarif"))
    probe.add_argument("--output", type=Path)
    config_scan = sub.add_parser("config-scan",
                                 help="Scan sshd/nginx/Apache/OpenSSL config files (or a ZIP)")
    config_scan.add_argument("paths", type=Path, nargs="+")
    posture_scan = sub.add_parser("posture-scan", help="Terraform, Kubernetes/Istio manifests, "
                                  "certificates, CSR, CRL and public keys (files, folders or a ZIP)")
    posture_scan.add_argument("paths", type=Path, nargs="+")
    key_scan = sub.add_parser("key-scan", help="Key lifecycle from AWS KMS / GCP KMS / Azure Key "
                                               "Vault exports or a key inventory (metadata only)")
    key_scan.add_argument("paths", type=Path, nargs="+")
    key_scan.add_argument("--max-rotation-days", type=int, default=365)
    sbom_scan = sub.add_parser("sbom-scan",
                               help="SBOM/lockfile -> OSV advisories -> version applicability + KEV")
    sbom_scan.add_argument("paths", type=Path, nargs="+")
    sbom_scan.add_argument("--offline", action="store_true",
                           help="use only the local cache and the pinned snapshot")
    eval_cve = sub.add_parser("evaluate-cve", help="E4/E5: retrieval ranking, knowledge staleness, "
                              "temporal vs random split")
    eval_cve.add_argument("--deps-corpus", type=Path, default=Path("corpus/deps"))
    eval_cve.add_argument("--nvd-corpus", type=Path, default=Path("corpus/cve"))
    eval_cve.add_argument("--output", type=Path)
    eval_deps = sub.add_parser("evaluate-deps",
                               help="E4: version-aware vs name-only dependency linkage")
    eval_deps.add_argument("--corpus", type=Path, default=Path("corpus/deps"))
    eval_deps.add_argument("--output", type=Path)
    review = sub.add_parser("review", help="Human sign-off on one finding (appended to the "
                                           "evidence chain; the finding is not edited)")
    review.add_argument("--finding", required=True)
    review.add_argument("--decision", required=True,
                        choices=("confirmed", "false_positive", "accepted_risk", "fixed"))
    review.add_argument("--reviewer", required=True)
    review.add_argument("--reason", required=True)
    review.add_argument("--expires", help="YYYY-MM-DD, required for accepted_risk (max 365 days)")
    compare = sub.add_parser("compare", help="Before/after scans: fixed / new / persisting / "
                                             "not re-checked")
    compare.add_argument("--baseline", required=True)
    compare.add_argument("--rescan", required=True)
    ci = sub.add_parser("ci", help="Scan PCAPs/logs/SBOMs, write SARIF, exit 1 when the gate "
                                   "reaches --fail-on")
    ci.add_argument("paths", type=Path, nargs="+")
    ci.add_argument("--fail-on", choices=("FAIL", "CONDITIONAL"), default="FAIL")
    ci.add_argument("--sarif", type=Path)
    ci.add_argument("--offline", action="store_true")
    ci.add_argument("--baseline", type=Path, help="baseline.yaml for audit-log hunting")
    assess = sub.add_parser("assess", help="Assess one release package (target.yaml + evidence "
                            "files) against SR-01..SR-08 and print the release gate")
    assess.add_argument("paths", type=Path, nargs="+",
                        help="Folder, ZIP or files of the package")
    assess.add_argument("--previous", metavar="AS-ID",
                        help="Earlier assessment of the same system, for the retest comparison")
    assess.add_argument("--offline", action="store_true")
    assess.add_argument("--html", type=Path, help="Write the HTML report")
    assess.add_argument("--json", type=Path, help="Write the full JSON report")
    assess.add_argument("--sarif", type=Path, help="Write findings for code scanning")
    assess.add_argument("--fail-on", choices=("CONDITIONAL", "FAIL"), default="FAIL")
    signoff = sub.add_parser("assess-sign", help="Record a person's decision on an assessment")
    signoff.add_argument("assessment")
    signoff.add_argument("--decision", choices=("approve", "reject"), required=True)
    signoff.add_argument("--reviewer", required=True)
    signoff.add_argument("--reason", required=True)
    bundle = sub.add_parser("bundle-scan", help="PCAP + audit log + SBOM from the same runs in "
                                                "one go; joins the parts by run id")
    bundle.add_argument("paths", type=Path, nargs="+",
                        help="files, folders (run1/, run2/ … kept as run ids) or a .zip")
    bundle.add_argument("--baseline", type=Path)
    bundle.add_argument("--offline", action="store_true")
    hunt = sub.add_parser("hunt-scan", help="Hunt in real audit logs (CloudTrail, Azure Key "
                                            "Vault, GCP Audit, auditd, Sysmon)")
    hunt.add_argument("paths", type=Path, nargs="+")
    hunt.add_argument("--baseline", type=Path,
                      help="baseline.yaml (known principals, automation roles, regions)")
    eval_hunt = sub.add_parser("evaluate-hunt", help="E6: hunting analytics on corpus/hunt")
    eval_hunt.add_argument("--corpus", type=Path, default=Path("corpus/hunt"))
    eval_hunt.add_argument("--output", type=Path)
    eval_hunt.add_argument("--arms", action="store_true",
                           help="compare rules, an anomaly model and both (needs '.[ml]')")
    eval_hunt.add_argument("--cloudtrail", type=Path, metavar="DIR",
                           help="with --arms: also the public AWS log named in "
                                "docs/evidence/hunt-real-log-protocol.json")
    telemetry = sub.add_parser("telemetry-scan", help="Scan secret-free key/nonce/token events "
                                                      "(JSONL): restart, fork, entropy, expiry")
    telemetry.add_argument("path", type=Path)
    rng_corpus = sub.add_parser("rng-corpus", help="Regenerate the D1 lab corpus (JSONL + "
                                                   "manifest with SHA-256)")
    rng_corpus.add_argument("--out", type=Path, required=True)
    rng_corpus.add_argument("--scale", type=int, default=1, choices=range(1, 21), metavar="1-20")
    eval_rng = sub.add_parser("evaluate-rng", help="E1: rules vs SP 800-90B statistics vs ML "
                                                   "(ML needs '.[ml]')")
    eval_rng.add_argument("--manifest", type=Path, default=Path("corpus/rng/manifest.json"))
    eval_rng.add_argument("--scale", type=int, default=8, choices=range(1, 21), metavar="1-20")
    eval_rng.add_argument("--output", type=Path)
    keygen = sub.add_parser("evidence-keygen", help="Create an ML-DSA-87 key pair for "
                                                    "signing evidence checkpoints")
    keygen.add_argument("--out", type=Path, required=True,
                        help="folder outside the database and the repository")
    checkpoint = sub.add_parser("evidence-checkpoint", help="Sign the current evidence chain "
                                                            "heads; keep the file append-only")
    checkpoint.add_argument("--key", type=Path, required=True)
    checkpoint.add_argument("--out", type=Path, required=True)
    verify_cp = sub.add_parser("evidence-verify", help="Compare the database with a signed "
                                                       "checkpoint (exit 1 if not valid)")
    verify_cp.add_argument("--checkpoint", type=Path, required=True)
    verify_cp.add_argument("--public-key", type=Path, required=True)
    audit = sub.add_parser("audit", help="Show the active-action audit log")
    audit.add_argument("--limit", type=int, default=50)
    docs = sub.add_parser("docs", help="Regenerate docs/RULES.md, docs/TRACEABILITY.md and the corpus digest")
    docs.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args()
    if args.command == "docs":
        from .docs_gen import write_docs

        for path in write_docs(args.root):
            print(f"wrote {path}")
        return
    if args.command == "intel-sync":
        from .intel_sync import sync

        snapshot = sync(use_nvd=args.nvd)
        print(f"{snapshot['snapshot_id']}: {len(snapshot['cves'])} CVE, "
              f"{len(snapshot['attack'])} ATT&CK techniques "
              f"(ATT&CK {snapshot['attack_provenance']['version']})")
        return
    if args.command == "report":
        _report(args)
        return
    if args.command == "probe":
        _probe(args)
        return
    if args.command == "config-scan":
        _config_scan(args)
        return
    if args.command == "posture-scan":
        _posture_scan(args)
        return
    if args.command == "sbom-scan":
        _sbom_scan(args)
        return
    if args.command == "key-scan":
        from .keylifecycle import KeyInventoryRejected, KeyLifecycleService, Policy

        settings = Settings.from_env()
        try:
            result = KeyLifecycleService(
                settings, EvidenceStore(settings.db_path),
                Policy(max_rotation_days=args.max_rotation_days)).scan_uploads(
                [(path.name, path.read_bytes()) for path in args.paths])
        except KeyInventoryRejected as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps({"summary": result.summary.model_dump(mode="json"),
                          "keys": result.inventory,
                          "findings": [f.model_dump(mode="json") for f in result.findings]},
                         indent=2, ensure_ascii=False))
        return
    if args.command == "review":
        _review(args)
        return
    if args.command == "compare":
        from .review import compare_scans

        settings = Settings.from_env()
        try:
            result = compare_scans(EvidenceStore(settings.db_path), args.baseline, args.rescan)
        except (KeyError, ValueError) as exc:
            raise SystemExit(f"Không so sánh được: {exc}") from exc
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    if args.command == "ci":
        raise SystemExit(_ci(args))
    if args.command == "assess":
        return _assess(args)
    if args.command == "assess-sign":
        return _assess_sign(args)
    if args.command == "bundle-scan":
        _bundle_scan(args)
        return
    if args.command == "evaluate-cve":
        from .deps.retrieval import evaluate as evaluate_cve
        text = json.dumps(evaluate_cve(args.deps_corpus, args.nvd_corpus), indent=2)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        print(text)
        return
    if args.command == "evaluate-deps":
        from .deps.evaluate import evaluate_dependencies

        result = evaluate_dependencies(args.corpus)
        text = json.dumps(result, indent=2, ensure_ascii=False)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text + "\n", encoding="utf-8")
            print(f"wrote {args.output}")
        print(json.dumps({k: result[k] for k in ("pairs", "version_aware", "name_only_baseline")
                          if k in result}, indent=2))
        return
    if args.command == "hunt-scan":
        from .hunt.service import HuntRejected, HuntScanService

        settings = Settings.from_env()
        try:
            result = HuntScanService(EvidenceStore(settings.db_path)).scan_uploads(
                [(path.name, path.read_bytes()) for path in args.paths],
                args.baseline.read_bytes() if args.baseline else None)
        except HuntRejected as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps({"summary": result.summary.model_dump(mode="json"),
                          "hunt": result.info,
                          "findings": [f.model_dump(mode="json") for f in result.findings]},
                         indent=2, ensure_ascii=False))
        return
    if args.command == "telemetry-scan":
        from .telemetry import TelemetryRejected, TelemetryScanService

        try:
            scan = TelemetryScanService(EvidenceStore(Settings.from_env().db_path)).scan_jsonl(
                args.path.read_bytes(), args.path.name)
        except TelemetryRejected as exc:
            raise SystemExit(str(exc)) from exc
        print(json.dumps({"summary": scan.summary.model_dump(mode="json"),
                          "event_count": scan.event_count,
                          "findings": [f.model_dump(mode="json") for f in scan.findings]},
                         indent=2, ensure_ascii=False))
        return
    if args.command == "rng-corpus":
        from .rng.generator import write_corpus

        manifest = write_corpus(args.out, args.scale)
        (args.out / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {len(manifest['scenarios'])} scenarios to {args.out}")
        return
    if args.command == "evaluate-rng":
        from .rng.evaluate import evaluate_rng

        result = evaluate_rng(args.scale, args.manifest)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                                   encoding="utf-8")
            print(f"wrote {args.output}")
        print(json.dumps({"dataset": result["dataset"],
                          "rules_heldout": result["rules_binary_heldout"],
                          "statistics_heldout": result["statistics_heldout"]["scenario_level"],
                          "ml_heldout": result["ml_heldout"]}, indent=2, ensure_ascii=False))
        return
    if args.command == "evaluate-hunt":
        from .hunt.evaluate import evaluate_hunt

        if args.arms:
            from .hunt.anomaly import evaluate_arms

            result = evaluate_arms(args.corpus, args.cloudtrail)
        else:
            result = evaluate_hunt(args.corpus)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                                   encoding="utf-8")
            print(f"wrote {args.output}")
        shown = ("status", "reason", "synthetic_cases", "public_cloudtrail_log") if args.arms \
            else ("case_count", "cases_passed", "overall")
        print(json.dumps({k: {n: v for n, v in result[k].items() if n != "cases"}
                          if isinstance(result[k], dict) else result[k]
                          for k in shown if k in result}, indent=2))
        return
    if args.command in {"evidence-keygen", "evidence-checkpoint", "evidence-verify"}:
        from .checkpoint import (
            CheckpointError,
            create_checkpoint,
            generate_keypair,
            read_json,
            verify_checkpoint,
        )

        try:
            if args.command == "evidence-keygen":
                private_path, public_path = generate_keypair(args.out)
                print(f"private key: {private_path} (0600, giữ ngoài DB/repo)")
                print(f"public key:  {public_path}")
                return
            store = EvidenceStore(Settings.from_env().db_path)
            if args.command == "evidence-checkpoint":
                signed = create_checkpoint(store, args.key.read_bytes())
                args.out.write_text(json.dumps(signed, indent=2) + "\n", encoding="utf-8")
                print(f"{args.out}: {signed['record_count']} records, {signed['run_count']} runs, "
                      f"root {signed['root']}")
                return
            result = verify_checkpoint(store, read_json(args.checkpoint),
                                       args.public_key.read_bytes())
        except (CheckpointError, OSError, ValueError) as exc:
            raise SystemExit(f"evidence: {exc}") from exc
        print(json.dumps(result, indent=2, ensure_ascii=False))
        raise SystemExit(0 if result["valid"] else 1)
    if args.command == "audit":
        settings = Settings.from_env()
        for row in EvidenceStore(settings.db_path).list_audit(args.limit):
            print(f"{row['created_at']}  {row['decision']:<6} {row['action']:<6} "
                  f"{row['target']}  ({row['reason']}) {row['scan_id'] or ''}")
        return
    if args.command == "serve":
        import uvicorn

        from .auth import TokenError, require_token_for_host

        try:
            require_token_for_host(args.host, Settings.from_env().api_token)
        except TokenError as exc:
            raise SystemExit(str(exc)) from exc
        uvicorn.run("keynonce_guard.app:app", host=args.host, port=args.port)
        return
    if args.command == "demo":
        _demo(args)
        return
    if args.command == "evaluate-captures":
        from .capture.evaluate import evaluate_captures

        print(json.dumps(evaluate_captures(args.corpus), indent=2, ensure_ascii=False))
        return
    if args.command == "capture-scan":
        _capture_scan(args)
        return
    if args.command == "ai-harness":
        print(json.dumps(run_ai_contract_harness(), indent=2, ensure_ascii=False))
        return
    if args.command == "evaluate":
        print(json.dumps(evaluate_corpus(args.corpus), indent=2, ensure_ascii=False))
        return
    settings = Settings.from_env()
    store = EvidenceStore(settings.db_path)
    service = ScanService(settings, store)
    result = service.scan_upload(args.path.name, args.path.read_bytes())
    print(
        json.dumps(
            {
                "summary": result.summary.model_dump(mode="json"),
                "findings": [f.model_dump(mode="json") for f in result.findings],
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def render_report(store: EvidenceStore, scan_id: str, settings: Settings, fmt: str) -> str:
    from .report import build_report, render_html, to_sarif

    report = build_report(store, scan_id, settings)
    if fmt == "html":
        return render_html(report)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), indent=2, ensure_ascii=False)
    return json.dumps(report, indent=2, ensure_ascii=False, default=str)


def _report(args: argparse.Namespace) -> None:
    from .report import ReportError

    settings = Settings.from_env()
    try:
        text = render_report(EvidenceStore(settings.db_path), args.scan_id, settings, args.format)
    except ReportError as exc:
        raise SystemExit(str(exc)) from exc
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        print(text)


def _parse_target(text: str) -> tuple[str, int]:
    host, sep, port = text.rpartition(":")
    if not sep or not port.isdigit():
        raise SystemExit(f"--target phải có dạng host:port, nhận '{text}'")
    return host.strip("[]"), int(port)


def _probe(args: argparse.Namespace) -> None:
    from .probe.scope import ScopeError, load_scope
    from .probe.service import ProbeService

    settings = Settings.from_env()
    store = EvidenceStore(settings.db_path)
    try:
        scope = load_scope(args.scope)
        targets = [_parse_target(t) for t in args.target] or None
        result = ProbeService(settings, store).run(scope, targets)
    except ScopeError as exc:
        raise SystemExit(f"Từ chối: {exc}") from exc
    if args.save_captures:
        args.save_captures.mkdir(parents=True, exist_ok=True)
        for name, data in result.captures.items():
            (args.save_captures / name).write_bytes(data)
    for target in result.targets:
        print(f"{target.host}:{target.port} -> {target.decision} ({target.reason}) "
              f"{target.protocol or ''}")
        for item in target.results:
            status = "ACCEPTED" if item.get("accepted") else (
                item.get("banner") or item.get("error") or f"alert {item.get('alert')}")
            print(f"    {item.get('variant'):<24} {status} {item.get('version') or ''} "
                  f"{item.get('cipher_suite') or ''}")
    if result.capture is None:
        print("Không có kết nối nào được thực hiện.")
        return
    scan_id = result.capture.summary.scan_id
    rules = sorted({f.rule_id for f in result.capture.findings})
    print(f"scan {scan_id}: {len(result.capture.findings)} findings {rules}")
    if args.report:
        text = render_report(store, scan_id, settings, args.report)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(text, encoding="utf-8")
            print(f"wrote {args.output}")
        else:
            print(text)


def _config_scan(args: argparse.Namespace) -> None:
    from .config_scan import ConfigRejected, ConfigScanService

    settings = Settings.from_env()
    try:
        result = ConfigScanService(settings, EvidenceStore(settings.db_path)).scan_uploads(
            [(path.name, path.read_bytes()) for path in args.paths])
    except ConfigRejected as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"summary": result.summary.model_dump(mode="json"),
                      "recognized": result.recognized,
                      "findings": [f.model_dump(mode="json") for f in result.findings]},
                     indent=2, ensure_ascii=False))


def _posture_scan(args: argparse.Namespace) -> None:
    from .archives import UploadRejected
    from .posture.service import PostureScanService

    settings = Settings.from_env()
    try:
        result = PostureScanService(settings, EvidenceStore(settings.db_path)).scan_uploads(
            _bundle_items(args.paths))
    except UploadRejected as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"summary": result.summary.model_dump(mode="json"),
                      "recognized": result.recognized,
                      "findings": [f.model_dump(mode="json") for f in result.findings]},
                     indent=2, ensure_ascii=False))


def _bundle_items(paths: list[Path]) -> list[tuple[str, bytes]]:
    """Files keep their path relative to the folder given, so run folders survive."""
    items: list[tuple[str, bytes]] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(p for p in path.rglob("*") if p.is_file() and not p.is_symlink()):
                items.append((child.relative_to(path).as_posix(), child.read_bytes()))
        else:
            items.append((path.name, path.read_bytes()))
    return items


def _review(args: argparse.Namespace) -> None:
    from .review import ReviewRejected, effective_review, record_review

    settings = Settings.from_env()
    store = EvidenceStore(settings.db_path)
    try:
        record = record_review(store, args.finding, args.decision, args.reviewer, args.reason,
                               args.expires)
    except KeyError as exc:
        raise SystemExit(f"Không tìm thấy finding {args.finding}") from exc
    except ReviewRejected as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"evidence_id": record.evidence_id,
                      "review": effective_review(store.evidence_for_finding(args.finding))},
                     indent=2, ensure_ascii=False, default=str))


def _ci(args: argparse.Namespace) -> int:
    """Exit code contract: 0 below the threshold, 1 at or above it, 2 when nothing ran."""
    from dataclasses import replace

    from .bundle import BundleService
    from .ingest import UploadRejected
    from .review import gate_exit_code

    settings = Settings.from_env()
    if args.offline:
        settings = replace(settings, offline=True)
    store = EvidenceStore(settings.db_path)
    try:
        result = BundleService(settings, store).scan_uploads(
            _bundle_items(args.paths), args.baseline.read_bytes() if args.baseline else None)
    except UploadRejected as exc:
        print(f"keynonce-guard ci: {exc}", file=sys.stderr)
        return 2
    if args.sarif:
        _write_sarif(args.sarif, store, settings, result.parts)
    code = gate_exit_code(result.gate["decision"], args.fail_on)
    print(json.dumps({"bundle_id": result.bundle_id, "gate": result.gate,
                      "parts": result.parts, "fail_on": args.fail_on, "exit_code": code},
                     indent=2, ensure_ascii=False))
    return code


def _write_sarif(path: Path, store: EvidenceStore, settings: Settings, parts: dict) -> None:
    from .report import build_report, to_sarif

    # GitHub refuses a file with two runs of one tool unless each run has its own category
    runs = [{**run, "automationDetails": {"id": f"keynonce-guard/{kind}/"}}
            for kind, part in parts.items() if part.get("scan_id")
            for run in to_sarif(build_report(store, part["scan_id"], settings))["runs"]]
    path.write_text(json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": runs}, indent=2, ensure_ascii=False), encoding="utf-8")


def _assess(args: argparse.Namespace) -> int:
    """Exit code as in ``ci``: 0 below the threshold, 1 at or above it, 2 when nothing ran."""
    from dataclasses import replace

    from .assessment import AssessmentService
    from .assessment_html import render_html, render_text
    from .ingest import UploadRejected
    from .review import gate_exit_code

    settings = Settings.from_env()
    if args.offline:
        settings = replace(settings, offline=True)
    store = EvidenceStore(settings.db_path)
    try:
        body = AssessmentService(settings, store).run(_bundle_items(args.paths), args.previous)
    except UploadRejected as exc:
        print(f"keynonce-guard assess: {exc}", file=sys.stderr)
        return 2
    if args.html:
        args.html.write_text(render_html(body), encoding="utf-8")
    if args.json:
        args.json.write_text(json.dumps(body, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.sarif:
        _write_sarif(args.sarif, store, settings, body["parts"])
    print(render_text(body))
    return gate_exit_code(body["gate"]["decision"], args.fail_on)


def _assess_sign(args: argparse.Namespace) -> int:
    from .assessment import AssessmentService
    from .ingest import UploadRejected

    settings = Settings.from_env()
    try:
        body = AssessmentService(settings, EvidenceStore(settings.db_path)).sign(
            args.assessment, args.decision, args.reviewer, args.reason)
    except KeyError:
        print(f"Không tìm thấy {args.assessment}", file=sys.stderr)
        return 2
    except UploadRejected as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(body["signoff"], indent=2, ensure_ascii=False))
    return 0


def _bundle_scan(args: argparse.Namespace) -> None:
    from dataclasses import replace

    from .bundle import BundleService
    from .ingest import UploadRejected

    settings = Settings.from_env()
    if args.offline:
        settings = replace(settings, offline=True)
    try:
        result = BundleService(settings, EvidenceStore(settings.db_path)).scan_uploads(
            _bundle_items(args.paths), args.baseline.read_bytes() if args.baseline else None)
    except UploadRejected as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps(result.as_dict(), indent=2, ensure_ascii=False))


def _sbom_scan(args: argparse.Namespace) -> None:
    from dataclasses import replace

    from .deps.service import DependencyRejected, DependencyScanService

    settings = Settings.from_env()
    if args.offline:
        settings = replace(settings, offline=True)
    try:
        result = DependencyScanService(settings, EvidenceStore(settings.db_path)).scan_uploads(
            [(path.name, path.read_bytes()) for path in args.paths])
    except DependencyRejected as exc:
        raise SystemExit(str(exc)) from exc
    print(json.dumps({"summary": result.summary.model_dump(mode="json"),
                      "dependencies": result.info,
                      "findings": [f.model_dump(mode="json") for f in result.findings]},
                     indent=2, ensure_ascii=False))


def _demo(args: argparse.Namespace) -> None:
    from .capture.service import CaptureScanService

    settings = Settings.from_env()
    store = EvidenceStore(settings.db_path)
    service = CaptureScanService(settings, store)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name in ("vulnerable-system", "hardened-system"):
        bundle = args.corpus / "demo" / f"{name}.zip"
        result = service.scan_uploads([(bundle.name, bundle.read_bytes())])
        target = args.output_dir / f"{name}-{result.summary.scan_id}.html"
        target.write_text(render_report(store, result.summary.scan_id, settings, "html"),
                          encoding="utf-8")
        rules = sorted({f.rule_id for f in result.findings})
        print(f"{name}: scan {result.summary.scan_id}, {len(result.findings)} findings "
              f"{rules} -> {target}")


def _capture_scan(args: argparse.Namespace) -> None:
    from .capture.service import CaptureScanService

    settings = Settings.from_env()
    items = [(path.name, path.read_bytes()) for path in args.paths]
    items += [(f"{path.stem}.keylog", path.read_bytes()) for path in args.keylog]
    if args.topology:
        items.append(("topology.json", args.topology.read_bytes()))
    store = None if args.no_store else EvidenceStore(settings.db_path)
    result = CaptureScanService(settings, store).scan_uploads(items)
    print(
        json.dumps(
            {
                "summary": result.summary.model_dump(mode="json"),
                "stats": result.stats.as_dict(),
                "findings": [f.model_dump(mode="json") for f in result.findings],
            },
            indent=2,
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    raise SystemExit(main())
