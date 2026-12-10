"""Local adapter: expose typed counts and trusted rule descriptions only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

ENGINE = Path(__file__).resolve().parent / "engine"
LEVELS = ("HIGH", "MEDIUM", "LOW", "INFO")


def summarize(path, analyze):
    data = json.loads(path.read_text(encoding="utf-8"))
    if path.name == "manifest.json":
        report = (path.parent / data["files"]["findings_json"]).resolve()
        if not report.is_relative_to(path.parent.resolve()) or report.suffix != ".json":
            raise ValueError()
        data = json.loads(report.read_text(encoding="utf-8"))
    counts = {level: data["severity_counts"][level] for level in LEVELS}
    if any(type(n) is not int or n < 0 for n in counts.values()):
        raise ValueError()
    result = {"severity_counts": counts}
    if data.get("platform") in ("dynamic-ios", "dynamic-android"):
        stats = data.get("metadata", {}).get("dynamic_stats", {})
        n = stats.get("captured_requests")
        result["captured_requests"] = n if type(n) is int and n >= 0 else None
        auth_n = stats.get("captured_auth_requests")
        result["captured_auth_requests"] = auth_n if type(auth_n) is int and auth_n >= 0 else None
        if data.get("metadata", {}).get("scan_mode") == "runtime-log":
            result["mode"] = "runtime-log"
    if analyze:
        patterns = json.loads((ENGINE / "rules/patterns.json").read_text())
        catalog = {r["id"]: r for group in patterns.values() if isinstance(group, list)
                   for r in group if isinstance(r, dict) and "id" in r}
        catalog["DYN-RUNTIME-LOGCAT-SECRET"] = {"recommendation": "Hapus pencatatan kredensial pada log aplikasi."}
        occurrences = Counter(f.get("rule_id") for f in data["findings"])
        result["rules"] = [{"id": rid, "count": occurrences[rid],
                            "guidance": rule.get("recommendation", "")}
                           for rid, rule in catalog.items() if rid in occurrences]
        result["uncatalogued_findings"] = sum(n for rid, n in occurrences.items() if rid not in catalog)
    return result


def scan(path):
    if path.suffix.lower() not in (".apk", ".ipa") or not path.is_file():
        raise ValueError()
    session = Path("output/flutter-security") / uuid4().hex
    session.mkdir(parents=True, mode=0o700)
    subprocess.run([sys.executable, str(ENGINE / "scan.py"), "--quiet", "--no-prompt",
                    "--no-pdf", "--mobsf-url", "", "--out", str(session), "--", str(path)],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True)
    report, = session.glob("*.json")
    # Use generated names in the handoff. Original filenames may contain app data.
    for suffix in (".json", ".md", ".html"):
        report.with_suffix(suffix).rename(session / ("report" + suffix))
    result = summarize(session / "report.json", False)
    return {**result, "report": str(session / "report.json"), "html": str(session / "report.html")}


def dynamic(path):
    if path.suffix.lower() != ".json" or not path.is_file():
        raise ValueError()
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config.get("allowed_domains"), list) or not config["allowed_domains"]:
        raise ValueError()
    session = Path("output/flutter-security") / uuid4().hex
    session.mkdir(parents=True, mode=0o700)
    subprocess.run([sys.executable, str(ENGINE / "dynamic_scan.py"), "--config", str(path),
                    "--no-prompt", "--no-pdf", "--quiet", "--out", str(session)],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True)
    report, = session.glob("*.json")
    for suffix in (".json", ".md", ".html"):
        report.with_suffix(suffix).rename(session / ("report" + suffix))
    result = summarize(session / "report.json", False)
    return {**result, "report": str(session / "report.json"), "html": str(session / "report.html")}


def inspect(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError()
    if isinstance(data.get("allowed_domains"), list):
        return {"kind": "config"}
    if path.name == "manifest.json" and "files" in data:
        return {"kind": "manifest"}
    if "severity_counts" in data:
        return {"kind": "report"}
    raise ValueError()


def audit_log(path, platform, scope_domain=None, visited_pages=()):
    if path.suffix.lower() not in (".log", ".txt") or not path.is_file():
        raise ValueError()
    sys.path.insert(0, str(ENGINE))
    from scanner.common import ScanSummary
    from scanner.dynamic_scanner import audit_runtime_logcat
    from scanner.report_generator import write_reports

    summary = ScanSummary(platform="dynamic-" + platform, target_path="", app_name="Runtime Log Audit")
    summary.metadata["scan_mode"] = "runtime-log"
    if scope_domain:
        summary.metadata["allowed_domains"] = [scope_domain]
    if visited_pages:
        summary.metadata["ui_pages_visited"] = list(dict.fromkeys(visited_pages))
    summary.metadata["dynamic_stats"] = {
        "captured_requests": 0,
        "captured_auth_requests": 0,
        "auth_replay_requests": 0,
        "logcat_audit": "audit log lokal saja",
    }
    summary.tools_used.append("runtime-log-audit")
    audit_runtime_logcat(path.read_text(encoding="utf-8", errors="replace"),
                        summary, set(), source_label="runtime log")
    session = Path("output/flutter-security") / uuid4().hex
    session.mkdir(parents=True, mode=0o700)
    reports = write_reports(summary, session, generate_pdf=False)
    result = summarize(reports["json"], False)
    return {**result, "visited_page_count": len(summary.metadata.get("ui_pages_visited", [])),
            "report": str(reports["json"]), "html": str(reports["html"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("scan", "dynamic", "inspect", "summary", "analyze", "runtime-android", "runtime-ios"), default="summary")
    parser.add_argument("--scope-domain", help="Domain yang dibatasi untuk audit runtime log.")
    parser.add_argument("--visited-page", action="append", default=[], help="Menu yang benar-benar dibuka dalam sesi runtime.")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        path = args.path.expanduser().resolve()
        if args.mode == "scan":
            result = scan(path)
        elif args.mode == "dynamic":
            result = dynamic(path)
        elif args.mode == "inspect":
            result = inspect(path)
        elif args.mode.startswith("runtime-"):
            result = audit_log(path, args.mode.removeprefix("runtime-"), args.scope_domain, args.visited_page)
        else:
            result = summarize(path, args.mode == "analyze")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        parser.exit(1, "Gagal memproses input. Periksa format, izin file, dan instalasi engine lokal.\n")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
