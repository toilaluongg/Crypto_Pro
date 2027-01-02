"""keynonce-guard: scan what was collected, explain what could not be checked."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from . import __version__, auth
from .ai import AIAdapter
from .ai_harness import run_ai_contract_harness
from .archives import UploadRejected
from .bundle import BundleService, route
from .config import Settings
from .html_report import render
from .review import (
    DECISIONS,
    ReviewRejected,
    compare_scans,
    effective_review,
    gate_exit_code,
    record_review,
)
from .rules import public_rule_catalog
from .storage import EvidenceStore

MARK = {"found": "PHÁT HIỆN", "not_seen": "không thấy", "partly": "một phần",
        "blind": "không kiểm được"}


def _collect(paths: list[Path]) -> list[tuple[str, bytes]]:
    items: list[tuple[str, bytes]] = []
    for path in paths:
        if path.is_dir():
            items += [(str(Path(path.name) / f.relative_to(path)), f.read_bytes())
                      for f in sorted(path.rglob("*")) if f.is_file() and not f.is_symlink()]
        else:
            items.append((path.name, path.read_bytes()))
    return items


def _print(result: dict) -> None:
    print(f"{result['bundle_id']}  khuyến nghị: {result['gate']['decision']}")
    for reason in result["gate"]["reasons"]:
        print(f"  - {reason}")
    ignored = [p for p, kind in result["routing"].items() if kind == "ignored"]
    if ignored:
        print(f"Bỏ qua {len(ignored)} tệp không dùng được: {', '.join(ignored[:5])}")
    print("\nLuật")
    for row in result["rules"]:
        print(f"  {row['group']}  {MARK[row['verdict']]:<16} {row['title']}")
    if result["findings"]:
        print("\nPhát hiện")
    for f in result["findings"][:50]:
        print(f"  {f['rule_id']}  {f['severity']:<8} {f['exploitability']['label']}: {f['title']}"
              f"\n         {f['location']['path']}:{f['location']['line']}  {f['finding_id']}")
    if result["next_inputs"]:
        print("\nNên thu thập tiếp")
    for item in result["next_inputs"][:3]:
        print(f"  {item['provide']} (mở thêm {len(item['opens'])} dấu hiệu)")


def _scan(args, settings: Settings, store: EvidenceStore) -> int:
    baseline = args.baseline.read_bytes() if args.baseline else None
    result = BundleService(settings, store).scan_uploads(_collect(args.paths), baseline).as_dict()
    _print(result)
    if args.json:
        args.json.write_text(json.dumps(result, ensure_ascii=False, indent=1, default=str),
                             encoding="utf-8")
    if args.html:
        args.html.write_text(render(result), encoding="utf-8")
    return gate_exit_code(result["gate"]["decision"], args.fail_on) if args.fail_on else 0


def _compare(args, store: EvidenceStore) -> int:
    old, new = store.get_bundle(args.old), store.get_bundle(args.new)
    if old is None or new is None:
        raise SystemExit("Không tìm thấy một trong hai lần quét")
    for kind in sorted(set(old["parts"]) | set(new["parts"])):
        before = old["parts"].get(kind, {}).get("scan_id")
        after = new["parts"].get(kind, {}).get("scan_id")
        if before and after:
            summary = compare_scans(store, before, after)["summary"]
            print(f"{kind}: đã sửa {summary['fixed']}, mới {summary['new']}, còn "
                  f"{summary['persisting']}, chưa kiểm lại {summary['not_rechecked']}")
        elif before:
            print(f"{kind}: lần sau không nộp lại, nên chưa có gì được coi là đã sửa")
        else:
            print(f"{kind}: chỉ có ở lần sau")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="keynonce-guard", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="phân tích tệp hoặc thư mục thu được từ hệ thống")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("--baseline", type=Path, help="baseline.yaml cho log")
    scan.add_argument("--json", type=Path)
    scan.add_argument("--html", type=Path)
    scan.add_argument("--fail-on", choices=["CONDITIONAL", "FAIL"])
    sub.add_parser("rules", help="13 luật và đầu vào của từng dấu hiệu")
    review = sub.add_parser("review", help="ghi quyết định của người duyệt")
    review.add_argument("finding_id")
    review.add_argument("--decision", required=True, choices=DECISIONS)
    review.add_argument("--reviewer", required=True)
    review.add_argument("--reason", required=True)
    review.add_argument("--expires-at")
    compare = sub.add_parser("compare", help="so hai lần quét sau khi sửa")
    compare.add_argument("old")
    compare.add_argument("new")
    explain = sub.add_parser("explain", help="giải thích một phát hiện (LLM nếu được bật)")
    explain.add_argument("finding_id")
    sub.add_parser("ai-harness", help="kiểm rào chắn của câu trả lời LLM")
    route_cmd = sub.add_parser("route", help="cho biết mỗi tệp được đọc như loại gì")
    route_cmd.add_argument("paths", nargs="+", type=Path)
    serve = sub.add_parser("serve", help="trang web")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for group in public_rule_catalog():
            print(f"{group['group']}  {group['title']}")
            for sign in group["signs"]:
                print(f"    {sign['rule_id']}  {sign['title']}  [{', '.join(sign['inputs'])}]")
        return 0
    if args.command == "ai-harness":
        report = run_ai_contract_harness()
        print(json.dumps(report["metrics"], indent=1))
        return 0 if report["metrics"]["pass_count"] == report["metrics"]["case_count"] else 1
    if args.command == "route":
        for name, data in _collect(args.paths):
            print(f"{route(name, data):<13} {name}")
        return 0
    settings = Settings.from_env()
    if args.command == "serve":
        import uvicorn

        from .app import create_app

        auth.require_token_for_host(args.host, settings.api_token)
        uvicorn.run(create_app(settings), host=args.host, port=args.port)
        return 0
    store = EvidenceStore(settings.db_path)
    try:
        if args.command == "scan":
            return _scan(args, settings, store)
        if args.command == "compare":
            return _compare(args, store)
        if args.command == "review":
            record_review(store, args.finding_id, args.decision, args.reviewer, args.reason,
                          args.expires_at)
            print(effective_review(store.evidence_for_finding(args.finding_id))["decision"])
            return 0
        finding = store.get_finding(args.finding_id)
        if finding is None:
            raise SystemExit("Không có phát hiện này")
        out = asyncio.run(AIAdapter(settings).explain(
            finding, store.evidence_for_finding(args.finding_id)))
        print(json.dumps(out.explanation.model_dump(mode="json"), ensure_ascii=False, indent=1))
        return 0
    except (UploadRejected, ReviewRejected, OSError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2
    except KeyError as exc:
        print(f"Không tìm thấy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
