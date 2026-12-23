"""Cek mandiri mobilescan (`cli.py --selfcheck`): aturan, renderer, modul lain, dan perilaku CLI tanpa APK."""
from __future__ import annotations

import argparse
import errno
import io
import json
import plistlib
import re
import struct
import sys
import tempfile
import zipfile
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import cli
import secret_selfcheck
from findings import HIGH_FLOOR

IOS_LIMITED_EXIT = 3
MAX_SCORE = 100
GATE_THRESHOLD = 70   # contoh ambang --fail-under di tes


def _check_stable_ids() -> None:
    """ID temuan tak bergantung urutan: temuan baru di depan tak menggeser ID temuan lain."""
    def ids(rows: list[tuple]) -> dict:
        F = cli.fscan.Findings()
        for cat, loc, title in rows:
            F.add("t", "low", "confirmed", cat, title, loc, "e", "r")
        return {x["title"]: x["id"] for x in F.items}
    a, b = ("MSTG-A", "AndroidManifest", "minSdk 24"), ("MSTG-B", "libapp.so", "B")
    before, after = ids([a, b]), ids([("MSTG-C", "x", "baru"), b, a])
    assert before["B"] == after["B"] and before["minSdk 24"] == after["minSdk 24"], (before, after)
    F = cli.fscan.Findings()
    for _ in range(2):
        F.add("t", "low", "confirmed", "MSTG-B", "B", "libapp.so", "e", "r")
    assert len({x["id"] for x in F.items}) == 2, "temuan kembar tetap dapat ID unik"


def _check_skipped_gitleaks_history() -> None:
    """Scan penuh lalu gitleaks tak bisa jalan (versi lama): secret "belum dicek ulang", bukan "beres"."""
    import subprocess
    from contextlib import redirect_stderr

    import history
    if not cli.GITLEAKS.is_file() or cli.gitleaks_run.too_old(str(cli.GITLEAKS)):
        print("cli: tes riwayat gitleaks-versi-lama DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        repo = Path(td) / "app"
        (repo / "lib").mkdir(parents=True)
        (repo / "pubspec.yaml").write_text("name: x\n")
        (repo / "lib" / "k.dart").write_text('const awsKey = "' + "AKIA" + 'Z7Q3LPKW4RHN2XVD";\n')
        g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        for cmd in (["init", "-q"], ["add", "-A"], [*g, "commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(repo), *cmd], check=True)
        for old in (False, True):
            out = io.StringIO()
            with patch.object(sys, "argv", ["mobilescan", "--source", str(repo), "--stdout", "--quiet"]), \
                    patch.object(cli.gitleaks_run, "too_old", (lambda g: "terlalu lama") if old else cli.gitleaks_run.too_old), \
                    redirect_stdout(out), redirect_stderr(io.StringIO()):
                assert cli.main() == 0, old
        diff = json.loads(out.getvalue())["previous_scan"]
        assert not diff["fixed"] and len(diff["unchecked"]) == 1, diff
        assert "belum dicek ulang" in cli.history_line(diff), cli.history_line(diff)


def _check_remember() -> None:
    """Riwayat tak boleh menimpa data laporan: laporan source memakai key `history` untuk secret riwayat git."""
    import history
    with history.temp_history_dir():
        rep = {"history": [{"RuleID": "x"}], "summary": {"score": None}}
        item = {"id": "S-1", "severity": "high", "title": "t"}
        cli.remember("source", rep, [item], ("com.x", "X"), "/r.json")
        diff = cli.remember("source", rep, [], ("com.x", "X"), "/r.json")
        assert rep["history"] == [{"RuleID": "x"}], "secret riwayat git tertimpa"
        assert [f["id"] for f in diff["fixed"]] == ["S-1"] and cli.history_line(diff).endswith("0 baru, 1 beres, 0 masih ada")


def _check_native_source_modules() -> None:
    """Modul FEI-143: deteksi app lintas platform dan repo Android Gradle (+ scan ujung ke ujung)."""
    import cross_platform
    import gradle_project
    cross_platform._selfcheck()
    gradle_project._selfcheck()
    gradle_project._selfcheck_scan(cli.GITLEAKS if cli.GITLEAKS.is_file() else None)


def _check_library_modules() -> None:
    """Celah library: OSV Pub (pubspec.lock) dan Maven (library Gradle, FEI-151)."""
    import gradle_libs_check
    import maven_version
    import osv
    maven_version._selfcheck()
    gradle_libs_check._selfcheck()
    osv._selfcheck()


def run_selfcheck(ap: argparse.ArgumentParser) -> int:
    """--selfcheck: tes aturan, renderer, dan modul lain tanpa APK, lalu tampilkan doctor."""
    if not cli.check_python()[0]:   # tes aturan butuh lib wajib (cvss); tanpa itu tampilkan `cara:` saja
        return cli.doctor(cli.GITLEAKS)
    cli.fscan._selfcheck()
    import rules_dex
    rules_dex._selfcheck()
    cli.rnd._selfcheck()
    # gitleaks_status JUJUR: diminta tapi biner absen → ran=False (bukan "0 secret = aman")
    assert cli.gitleaks_status(True, False)["ran"] is False, "gitleaks absen harus ran=False"
    assert cli.gitleaks_status(True, False)["reason"], "alasan skip harus ada"
    assert cli.gitleaks_status(True, True) == {"requested": True, "ran": True, "reason": None}, "ada biner harus ran"
    assert cli.gitleaks_status(False, True)["ran"] is False, "--no-gitleaks harus ran=False"
    import source_scan
    source_scan._selfcheck(cli.GITLEAKS)
    source_scan._selfcheck_app_scope(cli.GITLEAKS)
    source_scan._selfcheck_moved_app(cli.GITLEAKS)
    cli.gitleaks_run._selfcheck(str(cli.GITLEAKS) if cli.GITLEAKS.is_file() else None)
    import source_config
    source_config._selfcheck()
    _check_native_source_modules()
    _check_library_modules()
    import render_source
    render_source._selfcheck()
    render_source._selfcheck_outside_app()
    import ios_bridge
    ios_bridge._selfcheck()
    assert cli.ios_ready()[0], "lib wajib scan iOS (cvss) ada -> kemampuan iOS aktif"
    check_ios_cli()
    import merge
    merge._selfcheck()
    _check_stable_ids()
    import history
    history._selfcheck()
    history._selfcheck_unchecked()
    history._selfcheck_moved()
    secret_selfcheck.run()
    _check_remember()
    _check_cli_helpers(ap)
    _check_source_no_gitleaks()
    _check_outside_app_output()
    _check_no_gitleaks_history()
    _check_skipped_gitleaks_history()
    import leak_selfcheck
    leak_selfcheck.run(cli)
    assert "SecretHash" not in cli.to_json({"a": [{"SecretHash": "abc", "File": "x"}]}), "hash tak boleh ke laporan"
    print("cli selfcheck OK")
    return cli.doctor(cli.GITLEAKS)


def _check_cli_helpers(ap: argparse.ArgumentParser) -> None:
    """Laporan gabungan, nama file, gate --fail-under, mode scan, dan default --format."""
    import merge as _mg
    rs = cli.report_set(_mg.merge(*_mg._fixture()))
    assert sorted(rs) == ["apk", "gabungan", "source"] and all("<html" in h for h in rs.values()), "3 laporan"
    assert "lib/k.dart" not in rs["apk"] and "lib/k.dart" in rs["gabungan"], "laporan APK tak boleh memuat isi repo"
    assert cli._slug({"apk": {"target": {"app_name": "Todo App!"}}}) == "todo-app"
    assert re.fullmatch(r"\d+\.\d+\.\d+", cli.VERSION), f"-V harus versi plugin.json, bukan {cli.VERSION}"
    with tempfile.TemporaryDirectory() as td:   # review: nama berversi tak boleh terpotong
        with redirect_stdout(io.StringIO()):
            cli.write_report({}, "<p>", Path(td) / "combined-app-1.2.0", "both", False)
        assert sorted(p.name for p in Path(td).iterdir()) == ["combined-app-1.2.0.html", "combined-app-1.2.0.json"]
    assert cli._slug({"apk": {"target": {"app_name": "待办"}}, "package": "com.x.todo"}) == "com-x-todo", "non-Latin -> paket"
    gate = GATE_THRESHOLD   # Tanpa ambang: dilewati. Tanpa skor: gagal, kode app tak bisa dibuktikan lolos.
    assert [cli.fail_under_gate(gate - 1, gate, "a"), cli.fail_under_gate(gate + 1, gate, "a"),
            cli.fail_under_gate(None, gate, "a"), cli.fail_under_gate(gate, None, "a")] == [1, 0, cli.EXIT_CODE_LIMITED, 0], "gate --fail-under"
    assert [cli.scan_mode("a.apk", "repo"), cli.scan_mode(None, "repo"), cli.scan_mode("a.apk", None)] == [
        "combined", "source", "apk"], "APK + repo wajib jadi satu laporan"
    assert cli.SOURCE_DEFAULT_FORMAT == "json", "laporan HTML source tidak boleh dibuat tanpa diminta"
    assert ap.get_default("format") is None, "--format tanpa default supaya --source jatuh ke json"


def _source_repo(td: str) -> Path:
    """Repo git kecil berisi pubspec.yaml (app Flutter minimal) untuk uji --source."""
    import source_scan
    repo = Path(td) / "app"
    repo.mkdir()
    (repo / "pubspec.yaml").write_text("name: x\n")
    source_scan._git_commit_all(repo)
    return repo


def _run_main(argv: list[str]) -> dict:
    """Jalankan cli.main dengan --stdout; biner gitleaks dibuat tak ada supaya lupa melewatinya kelihatan."""
    import history
    out = io.StringIO()
    with patch.object(sys, "argv", ["mobilescan", *argv, "--stdout", "--quiet"]), \
            patch.object(cli, "GITLEAKS", Path("/tidak-ada/gitleaks")), history.temp_history_dir(), redirect_stdout(out):
        assert cli.main() == 0, argv
    return json.loads(out.getvalue())


def _check_source_no_gitleaks() -> None:
    """--no-gitleaks juga berlaku untuk scan source dan gabungan (dulu gitleaks source tetap jalan)."""
    import merge
    import source_scan
    with tempfile.TemporaryDirectory() as td:
        repo = _source_repo(td)
        rep = _run_main(["--source", str(repo), "--no-gitleaks"])
        assert rep["gitleaks"]["reason"] == source_scan.GITLEAKS_DISABLED, rep["gitleaks"]
        apk = Path(td) / "a.apk"
        apk.write_bytes(b"x")
        with patch.object(cli, "run_scan", return_value=merge._fixture()[0]):
            comb = _run_main([str(apk), "--source", str(repo), "--no-gitleaks"])
        assert comb["source"]["gitleaks"]["reason"] == source_scan.GITLEAKS_DISABLED, comb["source"]["gitleaks"]


def _check_outside_app_output() -> None:
    """Monorepo: nama folder app lewat penyaring, dan "0 secret" tak tertulis bila gitleaks tak jalan."""
    import render_source
    raw = "AKIA" + "QWERTYUIOPASDFGH/"   # terpecah: file ini tak terbaca sebagai kredensial
    out = {"outside_app": {"app_dir": raw, "credential_files": []}}
    line = cli.outside_app_line(out)
    assert raw not in line and "secret tidak dicek" in line, line
    html = render_source.outside_app_section(out)
    assert raw not in html and "Secret tidak dicek" in html and "Tidak ada secret" not in html
    checked = {"outside_app": {**out["outside_app"], "history": [], "working_tree": []}}
    assert "0 secret" in cli.outside_app_line(checked)


def _check_no_gitleaks_history() -> None:
    """Scan penuh lalu --no-gitleaks: secret tercatat "belum dicek ulang" di riwayat, bukan "beres"."""
    import history
    import source_scan
    if not cli.GITLEAKS.is_file() or cli.gitleaks_run.too_old(str(cli.GITLEAKS)):
        print("cli: tes riwayat --no-gitleaks DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        repo = Path(td) / "app"
        (repo / "lib").mkdir(parents=True)
        (repo / "pubspec.yaml").write_text("name: x\n")
        (repo / "lib" / "k.dart").write_text('const awsKey = "' + "AKIA" + 'Z7Q3LPKW4RHN2XVD";\n')
        source_scan._git_commit_all(repo)
        for extra in ([], ["--no-gitleaks"]):
            out = io.StringIO()
            with patch.object(sys, "argv", ["mobilescan", "--source", str(repo), *extra, "--stdout", "--quiet"]), \
                    redirect_stdout(out):
                assert cli.main() == 0, extra
        diff = json.loads(out.getvalue())["previous_scan"]
        assert not diff["fixed"] and len(diff["unchecked"]) == 1, diff
        assert "belum dicek ulang" in cli.history_line(diff), cli.history_line(diff)


# ---------- CLI untuk IPA (dulu cli._selfcheck_ios_cli) ----------
IOS_INFO = {"CFBundleIdentifier": "com.example.fixture", "CFBundleExecutable": "Fixture"}
IOS_ATS = {"NSAllowsArbitraryLoads": True}
# Tata letak Mach-O fixture mengikuti mach-o/loader.h dan codesign.
MH_MAGIC_64, CPU_ARM64, MH_EXECUTE, MH_PIE = 0xFEEDFACF, 0x0100000C, 2, 0x200000
LC_ENCRYPTION_INFO_64, LC_CODE_SIGNATURE, ENC_CMD_SIZE, SIG_CMD_SIZE = 0x2C, 0x1D, 24, 16
LC_SEGMENT_64, SEGMENT_CMD_SIZE = 0x19, struct.calcsize("<II16s4Q4I")
MACHO_CMDS_SIZE = ENC_CMD_SIZE + SIG_CMD_SIZE + SEGMENT_CMD_SIZE
MACHO_DATA_OFF = struct.calcsize("<8I") + MACHO_CMDS_SIZE
CSMAGIC_SUPERBLOB, CSMAGIC_ENTITLEMENTS, CSSLOT_ENTITLEMENTS = 0xFADE0CC0, 0xFADE7171, 5
BLOB_HDR, SUPERBLOB_HDR = 8, 20   # header blob entitlements; header superblob + satu indeks


def _ios_invoke(ipa: Path, *args: str, quiet: bool = True) -> tuple[int, str, str]:
    import history
    stdout, stderr = io.StringIO(), io.StringIO()
    argv = ["mobilescan", str(ipa), "--stdout", *args]
    if quiet:
        argv.append("--quiet")
    # riwayat ke folder sementara: tanpa ini app palsu fixture masuk /mobilescan-status user
    with patch.object(sys, "argv", argv), history.temp_history_dir(), \
            redirect_stdout(stdout), redirect_stderr(stderr):
        code = cli.main()
    return code, stdout.getvalue(), stderr.getvalue()


def _write_ios_fixture(ipa: Path, plist: bytes | None, *, main_bytes: bytes | None = b"fixture",
                       dart_bytes: bytes | None = None, flutter: bool = True) -> None:
    with zipfile.ZipFile(ipa, "w") as archive:
        bundle = "Payload/Fixture.app"
        if flutter:
            archive.writestr(f"{bundle}/Frameworks/Flutter.framework/Flutter", "fixture")
        if main_bytes is not None:
            archive.writestr(f"{bundle}/Fixture", main_bytes)
        if plist is not None:
            archive.writestr(f"{bundle}/Info.plist", plist)
        if dart_bytes is not None:
            archive.writestr(f"{bundle}/Frameworks/App.framework/App", dart_bytes)


def _check_ios_no_gitleaks(ipa: Path, gitleaks) -> None:
    code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0 and not err, err
    report = json.loads(out)
    assert report["scan_meta"]["gitleaks"] == cli.gitleaks_status(False, True)
    assert report["scan_meta"]["dart"]["ran"] is False
    assert report["scan_meta"]["entitlements"]["ran"] is False
    assert "dinonaktifkan (--no-gitleaks)" in cli.rnd.render(report)
    global_ats, = [f for f in report["findings"] if f["rule_id"] == "IOS-ATS-ARBITRARY-LOADS"]
    assert global_ats["severity"] == "high" and report["controls"][0]["state"] == "absent"
    gitleaks.assert_not_called()


def _check_ios_gitleaks_stages(ipa: Path, gitleaks) -> None:
    code, out, err = _ios_invoke(ipa, quiet=False)
    assert code == 0, err
    gl_meta = json.loads(out)["scan_meta"]["gitleaks"]
    assert gl_meta == {**cli.gitleaks_status(True, True), "not_scanned": list(cli.gitleaks_run.NOT_SCANNED_IPA)}, gl_meta
    for stage in ("Ekstraksi IPA", "Info.plist, Mach-O, dan entitlements",
                  "Analisis aset dan string Dart", "Gitleaks pada aset IPA"):
        assert re.search(rf"{re.escape(stage)} \([\d.]+ dtk\)", err), err
    gitleaks.assert_called_once()


def _check_ios_resource_errors(ipa: Path) -> None:
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO))
    for error, message in (
        (MemoryError(), "Memori tidak cukup"),
        (OSError(errno.ENOSPC, "No space left on device"), "Ruang disk tidak cukup"),
    ):
        with patch("ios_bridge.scan", side_effect=error):
            code, out, err = _ios_invoke(ipa, "--fail-under", "0")
        assert code == 2 and not out and message in err, (code, err)
        assert "Traceback" not in err and "Xcode" not in err, err


def _check_ios_gitleaks(ipa: Path) -> None:
    _write_ios_fixture(ipa, plistlib.dumps({**IOS_INFO, "NSAppTransportSecurity": IOS_ATS}))
    with patch("ios.ios_scanner.run_gitleaks", return_value=(True, [], "")) as gitleaks:
        _check_ios_no_gitleaks(ipa, gitleaks)
        _check_ios_gitleaks_stages(ipa, gitleaks)
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), dart_bytes=b"https://api.fixture.dev")
    with patch("ios.ios_scanner.run_gitleaks", return_value=(False, [], "gitleaks timeout")):
        code, out, err = _ios_invoke(ipa)
        assert code == 0, err
        report = json.loads(out)
        coverage = report["scan_meta"]
        assert coverage["code_limited"] and not coverage["dart"]["ran"]
        assert "Hanya string mentah yang diperiksa." in coverage["dart"]["reason"]
        assert not coverage["macho"]["ran"]
        assert report["endpoints"]["hosts"] == ["api.fixture.dev"]
        assert coverage["gitleaks"] == {"requested": True, "ran": False, "reason": "gitleaks timeout"}
        html = cli.rnd.render(report)
        assert "gitleaks timeout" in html and "Skor cakupan terbatas" in html
        notices = html.split('class="scope"')[0]
        assert coverage["macho"]["reason"] in notices and coverage["dart"]["reason"] in notices


def _ios_binaries() -> dict[str, bytes]:
    """Mach-O palsu: terenkripsi FairPlay (dengan entitlements get-task-allow), Mach-O polos, string Dart polos."""
    entitlements = plistlib.dumps({"get-task-allow": True})
    signature = struct.pack(">7I", CSMAGIC_SUPERBLOB, SUPERBLOB_HDR + BLOB_HDR + len(entitlements), 1,
                            CSSLOT_ENTITLEMENTS, SUPERBLOB_HDR,
                            CSMAGIC_ENTITLEMENTS, BLOB_HDR + len(entitlements)) + entitlements
    payload = b"http://encrypted.fixture.dev"
    # LIEF membaca isi signature melalui segmen __LINKEDIT.
    sig_off = MACHO_DATA_OFF + len(payload)
    commands = (
        struct.pack("<6I", LC_ENCRYPTION_INFO_64, ENC_CMD_SIZE, MACHO_DATA_OFF, len(payload), 1, 0),
        struct.pack("<4I", LC_CODE_SIGNATURE, SIG_CMD_SIZE, sig_off, len(signature)),
        struct.pack("<II16s4Q4I", LC_SEGMENT_64, SEGMENT_CMD_SIZE, b"__LINKEDIT",
                    sig_off, len(signature), sig_off, len(signature), 1, 1, 0, 0),
    )
    header = struct.pack("<8I", MH_MAGIC_64, CPU_ARM64, 0, MH_EXECUTE, len(commands), MACHO_CMDS_SIZE, 0, 0)
    encrypted = header + b"".join(commands) + payload + signature
    clear_main = struct.pack("<8I", MH_MAGIC_64, CPU_ARM64, 0, MH_EXECUTE, 0, 0, MH_PIE, 0)
    return {"encrypted": encrypted, "clear_main": clear_main,
            "clear_dart": clear_main + b"\0https://api.fixture.dev"}


def _check_ios_fairplay_case(ipa: Path, bins: dict[str, bytes], case: tuple) -> None:
    executable, dart, paths = case
    encrypted = executable == bins["encrypted"]
    _write_ios_fixture(ipa, plistlib.dumps({**IOS_INFO, "NSAppTransportSecurity": IOS_ATS}),
                       main_bytes=executable, dart_bytes=dart)
    with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
        gate_code, gate_out, gate_err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
        low_code, low_out, low_err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", str(MAX_SCORE))
    assert low_code == 1 and json.loads(low_out)["summary"]["score"] < MAX_SCORE, low_err
    assert "skor" in low_err and "cakupan analisis kode iOS terbatas" in low_err
    assert code == 0, err
    assert gate_code == IOS_LIMITED_EXIT and "cakupan analisis kode iOS terbatas" in gate_err
    report = json.loads(out)
    coverage = report["scan_meta"]
    assert coverage["code_limited"] and json.loads(gate_out)["scan_meta"] == coverage
    assert coverage["encrypted_binaries"] == paths
    assert coverage["macho"]["ran"] == (executable == bins["clear_main"])
    if encrypted:
        assert "FairPlay" in coverage["macho"]["reason"]
    assert coverage["entitlements"]["ran"] == encrypted
    assert coverage["dart"]["ran"] == (dart == bins["clear_dart"])
    expected = ["IOS-ATS-ARBITRARY-LOADS", "IOS-GET-TASK-ALLOW" if encrypted else "IOS-NO-STACK-CANARY"]
    rules = [f["rule_id"] for f in report["findings"]]
    assert rules == expected, (paths, rules)
    html = cli.rnd.render(report)
    assert "Analisis kode terbatas karena enkripsi FairPlay" in html and "Skor cakupan terbatas" in html


def _check_ios_fairplay(ipa: Path) -> None:
    bins = _ios_binaries()
    enc, main, dart = bins["encrypted"], bins["clear_main"], bins["clear_dart"]
    for case in ((enc, enc, ["Fixture", "Frameworks/App.framework/App"]),
                 (main, enc, ["Frameworks/App.framework/App"]),
                 (enc, dart, ["Fixture"])):
        _check_ios_fairplay_case(ipa, bins, case)

    for dart, expected_code in ((None, IOS_LIMITED_EXIT), (b"https://api.fixture.dev", IOS_LIMITED_EXIT), (bins["clear_dart"], 0)):
        _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=dart)
        with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
            code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
        assert code == expected_code, err
        assert json.loads(out)["scan_meta"]["code_limited"] == (expected_code == IOS_LIMITED_EXIT)


def _check_ios_encrypted_sdk(ipa: Path) -> None:
    bins = _ios_binaries()
    sdk = "Frameworks/Vendor.framework/Vendor"
    for main, expected in ((bins["clear_main"], 0), (b"unreadable", IOS_LIMITED_EXIT)):
        _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=bins["clear_dart"])
        with zipfile.ZipFile(ipa, "a") as archive:
            archive.writestr("Payload/Fixture.app/" + sdk, bins["encrypted"])
        with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
            code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
        assert code == expected, err
        report = json.loads(out)
        meta = report["scan_meta"]
        assert meta["encrypted_binaries"] == [sdk] and meta["code_limited"] == (expected == IOS_LIMITED_EXIT)
        html = cli.rnd.render(report)
        assert sdk in html and "Analisis kode terbatas karena enkripsi FairPlay" not in html
        assert ("Analisis kode iOS terbatas." in html) == (expected == IOS_LIMITED_EXIT)


def _check_ios_archive_errors(ipa: Path) -> None:
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO))
    for error in (zlib.error("invalid compressed data"), EOFError()):
        with patch("zipfile.ZipFile.extractall", side_effect=error):
            code, out, err = _ios_invoke(ipa)
        assert code == 2 and not out and "Pastikan file .ipa utuh" in err, err


def _check_ios_url_schemes(ipa: Path) -> None:
    types, schemes = "CFBundleURLTypes", "CFBundleURLSchemes"
    main = _ios_binaries()["clear_main"]
    for value, invalid, expected in (
        (1, [types], []),
        ([{schemes: "InvalidFixtureValue"}], [schemes], []),
        ([1, {schemes: ["demo", 2, "demo"]}, {schemes: ["other"]}], [types, schemes], ["demo", "other"]),
        ([{schemes: ["demo"]}], [], ["demo"]),
    ):
        info = {**IOS_INFO, types: value, "NSAppTransportSecurity": IOS_ATS}
        _write_ios_fixture(ipa, plistlib.dumps(info), main_bytes=main, flutter=False)
        code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
        assert code == 0, err
        report = json.loads(out)
        warnings = report["scan_meta"].get("plist_warnings", [])
        html = cli.rnd.render(report)
        assert len(warnings) == len(invalid) and all(w in html for w in warnings)
        assert all(any(key in w for w in warnings) for key in invalid)
        assert "InvalidFixtureValue" not in out + html
        findings = {f["rule_id"]: f for f in report["findings"]}
        assert "IOS-ATS-ARBITRARY-LOADS" in findings
        assert ("IOS-URL-SCHEMES" in findings) == bool(expected)
        if expected:
            assert findings["IOS-URL-SCHEMES"]["evidence"] == ", ".join(expected)


def _check_ios_bad_input(ipa: Path, tmp: str) -> None:
    code, out, err = _ios_invoke(ipa, "--source", tmp)
    assert code == 2 and not out and "--source" in err, (code, err)
    for plist, message in (
        (None, "Info.plist tidak ditemukan"),
        (plistlib.dumps(["fixture"]), "Info.plist harus berisi dictionary"),
        (b'<?xml version="1.0"?><plist>', "Info.plist tidak bisa dibaca"),
    ):
        _write_ios_fixture(ipa, plist)
        code, out, err = _ios_invoke(ipa, "--fail-under", "90")
        assert code == 2 and not out and message in err, (code, err)
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=None)
    code, out, err = _ios_invoke(ipa)
    assert code == 2 and not out and "CFBundleExecutable" in err, (code, err)
    invalid = Path(tmp) / "invalid.ipa"
    with zipfile.ZipFile(invalid, "w") as archive:
        archive.writestr("Payload/Fixture.app", "file, bukan direktori")
    code, out, err = _ios_invoke(invalid)
    assert code == 2 and not out and "Payload/*.app" in err, (code, err)


def _check_ios_bundles(ipa: Path) -> None:
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO))
    with zipfile.ZipFile(ipa, "a") as archive:
        extension = {**IOS_INFO, "CFBundleIdentifier": IOS_INFO["CFBundleIdentifier"] + ".extension",
                     "CFBundleExecutable": "Extension"}
        archive.writestr("Payload/Fixture.app/PlugIns/Extension.appex/Info.plist", plistlib.dumps(extension))
    code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0 and json.loads(out)["target"]["package"] == IOS_INFO["CFBundleIdentifier"], (code, err)

    with zipfile.ZipFile(ipa, "a") as archive:
        archive.writestr("Payload/Other.app/Info.plist", plistlib.dumps(IOS_INFO))
    code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 2 and not out and "Target scan ambigu" in err, (code, err)


def _check_ios_web_ats(ipa: Path) -> None:
    for enabled, expected in ((False, "present"), (True, "absent")):
        mixed_ats = {**IOS_ATS, "NSAllowsArbitraryLoadsInWebContent": enabled}
        _write_ios_fixture(ipa, plistlib.dumps({**IOS_INFO, "NSAppTransportSecurity": mixed_ats}))
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
        assert code == 0, err
        report = json.loads(out)
        findings = {f["rule_id"]: f for f in report["findings"]}
        global_ats = findings["IOS-ATS-ARBITRARY-LOADS"]
        assert global_ats["severity"] == "info" and "iOS 10" in global_ats["impact"]
        assert ("IOS-ATS-WEB-ARBITRARY-LOADS" in findings) == enabled
        assert report["controls"][0]["state"] == expected


def _check_ios_without_flutter(ipa: Path) -> None:
    bins = _ios_binaries()
    plist = plistlib.dumps({**IOS_INFO, "NSAppTransportSecurity": IOS_ATS})
    for main, limited in ((bins["clear_main"], False), (b"unreadable", True), (bins["encrypted"], True)):
        _write_ios_fixture(ipa, plist, main_bytes=main, flutter=False)
        with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
            code, out, err = _ios_invoke(ipa, "--no-gitleaks", quiet=False)
            gate, gated, message = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
            low, _, low_err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", str(MAX_SCORE))
        assert code == 0 and "Analisis aset dan string iOS" in err, err
        assert gate == (IOS_LIMITED_EXIT if limited else 0), message
        assert low == 1 and "skor" in low_err, low_err
        report = json.loads(out)
        assert report["target"]["flutter"] is False and report["summary"]["in_scope"] is True
        assert report["summary"]["score"] <= HIGH_FLOOR and report["summary"]["counts"]["high"] >= 1
        coverage = report["scan_meta"]
        assert json.loads(gated)["scan_meta"] == coverage
        assert coverage["dart"] == {"applicable": False, "ran": False, "reason": None}
        assert coverage["code_limited"] == limited and coverage["macho"]["ran"] != limited
        html = cli.rnd.render(report)
        assert report["target"]["platform_label"] == "iOS (IPA)"
        assert "<dt>Platform</dt><dd>iOS (IPA)</dd>" in html
        assert "Flutter" not in html and "Dart" not in html
        assert "App.framework/App tidak ditemukan" not in html and "Di luar cakupan" not in html
        assert ("Skor cakupan terbatas" in html) == limited
        assert ("Analisis kode terbatas karena enkripsi FairPlay" in html) == (main == bins["encrypted"])
        if main == b"unreadable":
            assert coverage["macho"]["reason"] in html


def _check_ios_env_history(ipa: Path) -> None:
    """Perubahan nama aturan tidak boleh memutus riwayat temuan yang sama."""
    import history

    bins = _ios_binaries()
    entries = []
    for flutter, rule in ((True, "FLUTTER-ENV-FILE"), (False, "IOS-ENV-FILE")):
        _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=bins["clear_main"], flutter=flutter,
                           dart_bytes=bins["clear_dart"] if flutter else None)
        with zipfile.ZipFile(ipa, "a") as archive:
            archive.writestr("Payload/Fixture.app/.env", "BUILD=fixture")
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
        assert code == 0, err
        report = json.loads(out)
        env, = [item for item in report["findings"] if item["rule_id"] == rule]
        assert env["severity"] == "medium" and env["confidence"] == "confirmed"
        assert env["cvss"]["id"] == "IOS_PACKAGED_ENV"
        entries.append({"time": "fixture", "findings": [env]})
    diff = history.compare(*entries)
    assert len(diff["still"]) == 1 and not diff["new"] and not diff["fixed"]


def _check_ios_native_signature(ipa: Path) -> None:
    """Jalur default (LIEF bila tersedia) dan parser bawaan membaca signature yang sama."""
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=_ios_binaries()["encrypted"], flutter=False)
    args = ("--no-gitleaks", "--fail-under", "0")
    code, out, err = _ios_invoke(ipa, *args)
    with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
        builtin_code, builtin_out, builtin_err = _ios_invoke(ipa, *args)
    assert code == builtin_code == IOS_LIMITED_EXIT, (err, builtin_err)
    report, builtin = json.loads(out), json.loads(builtin_out)
    assert report["scan_meta"]["entitlements"]["ran"] and builtin["scan_meta"]["entitlements"]["ran"]
    assert report["summary"] == builtin["summary"] and report["findings"] == builtin["findings"]
    assert [f["rule_id"] for f in report["findings"]] == ["IOS-GET-TASK-ALLOW"]


def _check_ios_invalid_commands(ipa: Path) -> None:
    """Perintah Mach-O rusak tidak boleh lolos sebagai pemeriksaan kode lengkap."""
    bins = _ios_binaries()
    header_size = struct.calcsize("<8I")
    size_field = header_size + struct.calcsize("<I")
    missing_pad = struct.calcsize("<5I")
    for size in (0, struct.calcsize("<II"), missing_pad, MACHO_CMDS_SIZE + 1):
        invalid = bytearray(bins["encrypted"])
        struct.pack_into("<I", invalid, size_field, size)
        for flutter in (False, True):
            _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), flutter=flutter,
                               main_bytes=bins["clear_main"] if flutter else invalid,
                               dart_bytes=invalid if flutter else None)
            with patch("ios.macho_analyzer._analyze_with_lief", return_value=None), \
                    patch("ios.ios_scanner.find_executable", return_value=None):
                code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
            assert code == IOS_LIMITED_EXIT, (size, flutter, code, err)
            report = json.loads(out)
            coverage = report["scan_meta"]
            check = coverage["dart" if flutter else "macho"]
            assert coverage["code_limited"] and not check["ran"]
            assert check["reason"] and check["reason"] in cli.rnd.render(report)


def _check_ios_empty_limited(ipa: Path) -> None:
    """Skor penuh saat parser gagal tidak boleh disajikan sebagai hasil bersih."""
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), flutter=False)
    with patch("ios.macho_analyzer._analyze_with_lief", return_value=None), \
            patch("ios.ios_scanner.find_executable", side_effect=lambda name: name if name == "otool" else None), \
            patch("ios.ios_scanner.run_cmd", return_value=(0, "Fixture: is not an object file", "")) as otool:
        code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", str(MAX_SCORE))
    otool.assert_called_once()
    assert code == IOS_LIMITED_EXIT, err
    report = json.loads(out)
    assert report["summary"]["score"] == MAX_SCORE and not report["findings"]
    html = cli.rnd.render(report)
    assert "Analisis kode terbatas." in html and "Tidak ada temuan berisiko tinggi/sedang" not in html
    assert "Tidak ada temuan pada bagian yang diperiksa." in html


def _check_ios_app_framework(ipa: Path) -> None:
    """Nama App.framework sendiri belum cukup untuk menyimpulkan adanya Flutter."""
    bins = _ios_binaries()
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=bins["clear_main"],
                       dart_bytes=bins["encrypted"], flutter=False)
    for flutter in (False, True):
        if flutter:
            with zipfile.ZipFile(ipa, "a") as archive:
                archive.writestr("Payload/Fixture.app/Frameworks/App.framework/flutter_assets/AssetManifest.bin", b"")
        with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
            code, out, err = _ios_invoke(ipa, "--no-gitleaks", "--fail-under", "0")
        assert code == (IOS_LIMITED_EXIT if flutter else 0), err
        report = json.loads(out)
        assert report["target"]["flutter"] == flutter
        assert report["scan_meta"]["code_limited"] == flutter
        assert report["scan_meta"]["encrypted_binaries"] == ["Frameworks/App.framework/App"]
        assert ("Analisis kode terbatas karena enkripsi FairPlay" in cli.rnd.render(report)) == flutter


def _check_ios_sdk_urls(ipa: Path) -> None:
    main = _ios_binaries()["clear_main"]
    sdk = b"https://M.Facebook.com/dialog/oauth"
    analytics = b"https://api.mixpanel.com/login\0https://app-measurement.com/auth"
    app = b"https://api.fixture.dev"
    for flutter in (False, True):
        for urls, hosts, auth in (
            (sdk + b"\0" + analytics, [], False),
            (b"https://pub.dev/packages\0https://cdn.jsdelivr.net\0https://developer.android.com", [], False),
            (app + b"/status," + sdk, ["api.fixture.dev"], False),
            (sdk + b"," + app + b"/login", ["api.fixture.dev"], True),
            (b"https://myfacebook.com/dialog/oauth", ["myfacebook.com"], True),
        ):
            binary = main + b"\0" + urls
            _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main if flutter else binary,
                               dart_bytes=binary if flutter else None, flutter=flutter)
            code, out, err = _ios_invoke(ipa, "--no-gitleaks")
            assert code == 0, err
            report = json.loads(out)
            assert report["endpoints"]["hosts"] == hosts, report["endpoints"]
            assert (report["context"]["level"] == "high") == auth, report["context"]

    storage = b"\0https://firebasestorage.googleapis.com/v0/b/fixture.appspot.com/o"
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=main + storage)
    code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0, err
    report = json.loads(out)
    assert not report["endpoints"]["hosts"] and report["context"]["level"] == "medium"
    assert any("Firebase" in signal for signal in report["context"]["signals"])


def _check_ios_dart_relative_paths(ipa: Path) -> None:
    from ios.analyzers.flutter import _dart_facts

    main = _ios_binaries()["clear_main"]
    relative_paths = ["/api/v1/users", "/auth/login"]
    lines = ["https://api.app.id", *relative_paths, "https://m.facebook.com/dialog/oauth"]
    facts = _dart_facts("\n".join(lines), lines)
    assert facts["endpoints"] == relative_paths
    assert facts["endpoint_count"] == len(relative_paths)
    dart = main + b"\0" + "\0".join(lines).encode()
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=dart)
    code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0, err
    report = json.loads(out)
    assert report["endpoints"]["hosts"] == ["api.app.id"]
    assert report["context"]["level"] == "high", report["context"]
    html = cli.rnd.render(report)
    assert "pinning &amp; secure storage DIHARAPKAN" in html
    assert all(path not in out + html for path in relative_paths)


def _check_ios_dart_template_urls(ipa: Path) -> None:
    main = _ios_binaries()["clear_main"]
    sdk = (b"https://api.mixpanel.com/{project}/auth/login"
           b"\0https://{tenant}.mixpanel.com/oauth/token")
    for app, auth in ((b"https://api.fixture.dev/status", False),
                      (b"https://api.fixture.dev/{tenant}/auth/login", True)):
        # A comma without whitespace can separate templated SDK and app URLs.
        dart = main + b"\0" + sdk + b"," + app
        _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=dart)
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
        assert code == 0, err
        report = json.loads(out)
        assert report["endpoints"]["hosts"] == ["api.fixture.dev"]
        assert (report["context"]["level"] == "high") == auth, report["context"]


def _check_ios_template_hosts(ipa: Path) -> None:
    main = _ios_binaries()["clear_main"]
    for flutter in (False, True):
        for host, auth in (
            ("{tenant}.app.id", True),
            ("api-{env}.app.id", True),
            ("{env}-api.app.id", True),
            ("api.{env}.app.id", True),
            ("{tenant}.mixpanel.com", False),
            ("api-{env}.mixpanel.com", False),
            ("{tenant}.{domain}", False),
        ):
            url = f"https://{host}/auth/login"
            binary = main + b"\0" + url.encode()
            _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main if flutter else binary,
                               dart_bytes=binary if flutter else None, flutter=flutter)
            code, out, err = _ios_invoke(ipa, "--no-gitleaks")
            assert code == 0, err
            report = json.loads(out)
            assert report["endpoints"]["hosts"] == []
            assert (report["context"]["level"] == "high") == auth, report["context"]
            html = cli.rnd.render(report)
            assert ("pinning &amp; secure storage DIHARAPKAN" in html) == auth
            assert host not in out + html and "/auth/login" not in out + html


def _check_ios_mixed_bundle(ipa: Path) -> None:
    """Kode utama dan Dart dapat hidup bersama. Jangan bocorkan isi URL ke laporan."""
    bins = _ios_binaries()
    main = bins["clear_main"] + b"\0HTTPS://User:FixturePass@APP.fixture.dev/login?x=PrivateQuery"
    main += b"\0https://api.fixture.dev\0https://developer.apple.com\0https://[invalid"
    main += b"\0https://your-server.dev/login\0https://xxxx.fixture.dev/login\0https://bad.fixture.dev:bad/login"
    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), main_bytes=main, dart_bytes=bins["clear_dart"])
    with zipfile.ZipFile(ipa, "a") as archive:
        for name in ("main.jsbundle", "Frameworks/React.framework/React", "capacitor.config.json",
                     "public/index.html", "www/cordova.js", "www/index.html"):
            archive.writestr("Payload/Fixture.app/" + name, b"")
    with patch("ios.macho_analyzer._analyze_with_lief", return_value=None):
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0, err
    report = json.loads(out)
    detected = report["target"]["technologies"]
    assert set(detected) == {"flutter", "react_native", "capacitor", "cordova"}, detected
    assert set(report["scan_meta"]["detection_only"]) == set(detected) - {"flutter"}
    assert report["scan_meta"]["dart"]["ran"] and report["scan_meta"]["macho"]["ran"]
    assert report["endpoints"]["hosts"] == ["api.fixture.dev", "app.fixture.dev"]
    assert report["context"]["level"] == "high"
    html = cli.rnd.render(report)
    assert "Belum ada analisis khusus untuk React Native" in html
    assert all(token not in out + html for token in ("FixturePass", "PrivateQuery", "/login?"))


def _check_ios_component_evidence(ipa: Path) -> None:
    from ios.macho_analyzer import MachOInfo

    _write_ios_fixture(ipa, plistlib.dumps(IOS_INFO), flutter=False)
    with zipfile.ZipFile(ipa, "a") as archive:
        archive.writestr("Payload/Fixture.app/main.jsbundle", b"")
        archive.writestr("Payload/Fixture.app/public/index.html", b"")
    main = MachOInfo(engine="fixture", has_swift_metadata=True, objc_methods=["viewDidLoad"],
                     imported_symbols=["_SecItemCopyMatching", "_OBJC_CLASS_$_PKPaymentRequest", "_OBJC_CLASS_$_RCTeam"])
    with patch("ios.ios_scanner.audit_macho_binary", return_value=main):
        code, out, err = _ios_invoke(ipa, "--no-gitleaks")
    assert code == 0, err
    report = json.loads(out)
    assert set(report["target"]["technologies"]) == {"swift", "objc_runtime"}
    assert not report["scan_meta"]["detection_only"]
    keychain = next(c for c in report["controls"] if c["id"] == "keychain")
    assert keychain["state"] == "unknown" and "Referensi API Keychain" in keychain["note"]
    assert "Apple Pay" in cli.rnd.render(report)


def check_ios_cli() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        ipa = Path(tmp) / "fixture.ipa"
        _check_ios_sdk_urls(ipa)
        _check_ios_dart_relative_paths(ipa)
        _check_ios_dart_template_urls(ipa)
        _check_ios_template_hosts(ipa)
        _check_ios_url_schemes(ipa)
        _check_ios_mixed_bundle(ipa)
        _check_ios_component_evidence(ipa)
        _check_ios_without_flutter(ipa)
        _check_ios_invalid_commands(ipa)
        _check_ios_empty_limited(ipa)
        _check_ios_native_signature(ipa)
        _check_ios_env_history(ipa)
        _check_ios_app_framework(ipa)
        _check_ios_resource_errors(ipa)
        _check_ios_gitleaks(ipa)
        _check_ios_fairplay(ipa)
        _check_ios_encrypted_sdk(ipa)
        _check_ios_archive_errors(ipa)
        _check_ios_bad_input(ipa, tmp)
        _check_ios_bundles(ipa)
        _check_ios_web_ats(ipa)
