#!/usr/bin/env python3
"""Scan kebocoran dari repo Flutter: riwayat git + file sekarang + file kredensial ter-commit.

Aturan keras: nilai secret TIDAK PERNAH keluar dari modul ini.
- gitleaks selalu dengan --redact, dan dari hasilnya cuma field di SAFE_FIELDS yang diambil.
- File kredensial hanya didaftar NAMANYA (git ls-files), isinya tidak pernah dibuka.
- "Ikut ke APK" diputuskan dari path + daftar assets di pubspec.yaml, bukan dari isi file.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

SAFE_FIELDS = ("RuleID", "File", "StartLine", "Commit", "Date")  # + "Name" (lihat _var_name)
CRED_FILE_RX = re.compile(
    r"\.(jks|keystore|p12|pem|key)$|(^|/)key\.properties$|(^|/)google-services\.json$"
    r"|(^|/)GoogleService-Info\.plist$|(^|/)\.env(\.[^/]*)?$", re.I)
TEMPLATE_RX = re.compile(r"\.(example|sample|template|dist)$", re.I)
GITLEAKS_TIMEOUT = 300  # detik per mode; repo besar + riwayat panjang


def _git(repo: Path, *args: str, stdin: str | None = None) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], input=stdin,
                       capture_output=True, text=True, check=True)
    return r.stdout


def pubspec_assets(repo: Path) -> list[str]:
    """Daftar `flutter: assets:` dari pubspec.yaml (parser baris sederhana, tanpa PyYAML)."""
    p = repo / "pubspec.yaml"
    if not p.is_file():
        return []
    out, in_flutter, in_assets = [], False, False
    for raw in p.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            in_flutter, in_assets = line.strip() == "flutter:", False
        elif in_flutter and line.strip() == "assets:":
            in_assets, assets_indent = True, indent
        elif in_assets and indent > assets_indent and line.strip().startswith("-"):
            out.append(line.strip()[1:].strip().strip("'\""))
        elif in_assets and indent <= assets_indent:
            in_assets = False
    return out


def ships_in_apk(path: str, assets: list[str], app_prefix: str = "") -> bool:
    """lib/** dikompilasi ke libapp.so; assets ikut dibundel. Entri asset berakhiran / = folder.
    `path` relatif ke root git; `app_prefix` = folder app Flutter di dalamnya (monorepo), mis. "mobile/"."""
    if not path.startswith(app_prefix):
        return False
    path = path[len(app_prefix):]
    if path.startswith("lib/"):
        return True
    return any(path == a or (a.endswith("/") and path.startswith(a)) for a in assets)


def _safe(finding: dict) -> dict:
    out = {k: finding.get(k) for k in SAFE_FIELDS if finding.get(k) not in (None, "")}
    if out.get("Commit"):
        out["Commit"] = out["Commit"][:12]
    return out


def _gitleaks(gitleaks: Path, mode: str, target: Path) -> list[dict]:
    with tempfile.TemporaryDirectory() as td:
        rep = Path(td) / "r.json"
        cmd = [str(gitleaks), mode, ".", "--redact", "-f", "json", "-r", str(rep),
               "--exit-code", "0", "--no-banner", "-l", "error"]
        if mode == "dir":
            cmd.append("--follow-symlinks")
        subprocess.run(cmd, cwd=target, capture_output=True, text=True, check=True, timeout=GITLEAKS_TIMEOUT)
        raw = json.loads(rep.read_text() or "[]")
    out = []
    for f in raw:
        safe = _safe({**f, "File": f.get("SymlinkFile") or f["File"]})
        if mode == "dir":  # mode dir lewat symlink: File = path asli absolut (bisa dibaca script)
            name = _var_name(Path(f["File"]), f.get("StartLine", 0), f.get("EndColumn", 0))
            if name:
                safe["Name"] = name
        out.append(safe)
    return out


NAME_RX = re.compile(
    r"""^\s*(?:(?:static|const|final|late|var|val|let|export|private|public)\s+)*"""
    r"""(?:[\w<>?,\[\]]+\s+)?["']?([A-Za-z_][\w.-]{0,63})["']?\s*[:=]""")


def _var_name(path: Path, line: int, end_col: int) -> str | None:
    """Nama variabel/kunci di baris temuan (mis. supabaseAnonKey), TANPA nilainya, supaya
    Claude bisa menilai jenis secret tanpa membuka file.
    Pengaman: secret harus BERAKHIR setelah tanda = / : (artinya secret ada di sisi nilai).
    Kalau secret berakhir sebelum tanda itu, secret ada di posisi nama (mis. kunci YAML)
    -> None. (StartColumn tak bisa dipakai: aturan generic gitleaks mulai cocok dari nama.)
    Baris lanjutan tanpa = / : (nilai multi-baris, ternary) -> None."""
    try:
        with path.open(errors="replace") as fh:
            text = next((ln for i, ln in enumerate(fh, 1) if i == line), "")
    except OSError:
        return None
    m = NAME_RX.match(text)
    if not m or not end_col or end_col <= m.end():
        return None
    name = m.group(1)
    # jaga-jaga: nama yang mirip nilai acak (panjang / banyak angka) tak dikeluarkan
    return None if len(name) > 40 or sum(c.isdigit() for c in name) >= 4 else name


def _scan_tree(gitleaks: Path, root: Path) -> list[dict]:
    """Pindai file sekarang yang TIDAK di-ignore git (tracked + untracked baru).
    gitleaks dir tak paham .gitignore; tanpa ini build/.dart_tool (bisa GB-an) ikut dibaca lalu
    hasilnya cuma dibuang. Caranya: kebun symlink sementara berisi file yang relevan saja."""
    files = _git(root, "ls-files", "-co", "--exclude-standard", "-z").split("\0")
    real_root = root.resolve()
    with tempfile.TemporaryDirectory() as farm:
        for f in filter(None, files):
            src, dst = root / f, Path(farm) / f
            # gitleaks dijalankan --follow-symlinks: symlink di repo yang menunjuk ke LUAR repo
            # (mis. ~/.ssh) jangan ikut dipindai. Hanya file yang hasil resolve-nya di dalam repo.
            if src.is_file() and src.resolve().is_relative_to(real_root):
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.symlink_to(src)
        return _gitleaks(gitleaks, "dir", Path(farm))


def scan(repo: Path, gitleaks: Path | None) -> dict:
    root = Path(_git(repo, "rev-parse", "--show-toplevel").strip())
    rel = repo.resolve().relative_to(root.resolve()).as_posix()
    prefix = "" if rel == "." else rel + "/"
    assets = pubspec_assets(repo)
    tag = lambda fs: [{**f, "ships_in_apk": ships_in_apk(f["File"], assets, prefix)} for f in fs]  # noqa: E731

    cred = [p for p in _git(root, "ls-files").splitlines() if CRED_FILE_RX.search(p)]
    report = {
        "repo": str(root),
        "app_dir": prefix or ".",
        "pubspec_assets": assets,
        "credential_files": [{"path": p, "template": bool(TEMPLATE_RX.search(p)),
                              "ships_in_apk": ships_in_apk(p, assets, prefix)} for p in cred],
    }
    if not gitleaks or not gitleaks.is_file():
        report["gitleaks"] = {"ran": False, "reason": f"biner gitleaks tak ditemukan ({gitleaks}); "
                                                      "pasang gitleaks atau set FLUTTERSCAN_GITLEAKS"}
        return report
    report["gitleaks"] = {"ran": True, "reason": None, "redacted": True}
    report["history"] = tag(_gitleaks(gitleaks, "git", root))
    report["working_tree"] = tag(_scan_tree(gitleaks, root))
    return report


def _selfcheck(gitleaks: Path | None) -> None:
    assert ships_in_apk("lib/a.dart", []) and not ships_in_apk("test/a.dart", [])
    assert ships_in_apk(".env", [".env"]) and ships_in_apk("assets/x/y.json", ["assets/"])
    assert not ships_in_apk("assets2/y", ["assets/"])
    assert ships_in_apk("mobile/lib/a.dart", [], "mobile/") and not ships_in_apk("lib/a.dart", [], "mobile/")
    for p in ("android/app/upload.jks", "android/key.properties", ".env", ".env.prod",
              "android/app/google-services.json"):
        assert CRED_FILE_RX.search(p), p
    assert not CRED_FILE_RX.search("lib/env.dart") and not CRED_FILE_RX.search("README.md")
    assert TEMPLATE_RX.search(".env.example")

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "pubspec.yaml").write_text(
            "name: x\nflutter:\n  uses-material-design: true\n  assets:\n    - .env\n    - assets/\n")
        assert pubspec_assets(repo) == [".env", "assets/"], pubspec_assets(repo)
        if not gitleaks or not gitleaks.is_file():
            print("source_scan selfcheck OK (tes anti-bocor DILEWATI: gitleaks tak ada)")
            return
        # Tes anti-bocor: tanam secret palsu (dirakit runtime supaya file ini sendiri tak memicu
        # scanner), commit, scan, lalu pastikan nilainya tak muncul DI MANA PUN di output.
        fake = "AKIA" + "Z7Q3LPKW4RHN2XVD"
        (repo / "lib").mkdir()
        (repo / "lib" / "k.dart").write_text(f'const awsKey = "{fake}";\n')
        # nilai multi-baris: nama tak boleh ditebak dari baris lanjutan (yang isinya nilai)
        (repo / "lib" / "m.dart").write_text(f'final multi =\n    "{fake}";\n')
        # secret di POSISI nama (kunci YAML): nama = secret itu sendiri -> wajib tak keluar
        (repo / "k.yaml").write_text(f"{fake}: true\n")
        (repo / ".env").write_text(f"AWS_KEY={fake}\n")
        # Review atasan #5: symlink ke file di LUAR repo tak boleh ikut dipindai
        outside = Path(tempfile.mkdtemp())
        (outside / "s.env").write_text("AWS_KEY=" + "AKIA" + "Q8W2ERTY5UIOPLKJ" + "\n")
        (repo / "link.env").symlink_to(outside / "s.env")
        g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), *g, "commit", "-qm", "x"], check=True)
        rep = scan(repo, gitleaks)
        shutil.rmtree(outside)
        assert not any(f["File"] == "link.env" for f in rep["working_tree"]), "symlink ke luar repo ikut dipindai"
        dumped = json.dumps(rep)
        assert fake not in dumped and fake[4:] not in dumped, "NILAI SECRET BOCOR ke output"
        assert any(f["File"] == "lib/k.dart" and f["ships_in_apk"] for f in rep["history"]), rep
        assert any(f["File"] == "lib/k.dart" and f.get("Name") == "awsKey" for f in rep["working_tree"]), rep
        multi = [f for f in rep["working_tree"] if f["File"] == "lib/m.dart"]
        assert multi and all("Name" not in f for f in multi), rep
        as_key = [f for f in rep["working_tree"] if f["File"] == "k.yaml"]
        assert as_key and all("Name" not in f for f in as_key), rep
        assert {"path": ".env", "template": False, "ships_in_apk": True} in rep["credential_files"], rep
    print("source_scan selfcheck OK (termasuk tes anti-bocor)")


if __name__ == "__main__":
    import os
    import shutil
    import sys
    gl = os.environ.get("FLUTTERSCAN_GITLEAKS") or shutil.which("gitleaks")
    if sys.argv[1:] == ["--selfcheck"]:
        _selfcheck(Path(gl) if gl else None)
    else:
        print(json.dumps(scan(Path(sys.argv[1]), Path(gl) if gl else None), indent=1))
