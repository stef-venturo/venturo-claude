"""Selfcheck riwayat git (FEI-166): setelan git pemakai tak boleh mengosongkan hasil scan, nama file yang bukan
UTF-8 tak menghentikan scan, dan lokasi secret mengikuti urutan commit. Repo git sungguhan bila gitleaks ada."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import git_renames
import git_settings
import gitleaks_run
import history
import merge
import source_scan
from rename_selfcheck import FILE_LINES, KEY, SERVER_KEY, _move, _write

IDENTITY = ("-c", "user.name=t", "-c", "user.email=t@t")
# Tiap setelan ini dulu membuat gitleaks menemukan 0 secret (atau melewati commit pertama) tanpa pesan.
HARMFUL = ({"color.ui": "always"}, {"color.diff": "always"}, {"log.showSignature": "true"}, {"log.showRoot": "false"}, {"core.bigFileThreshold": "1"},
           {"color.ui": "always", "log.showSignature": "true", "log.showRoot": "false"})
# Tidak menghilangkan secret, tapi path / commit-nya salah sehingga lokasi secret ikut salah.
DISTORTING = ({"diff.noprefix": "true"}, {"diff.dstPrefix": "x/y/"}, {"diff.srcPrefix": "x/y/", "diff.dstPrefix": "OLD"}, {"log.abbrevCommit": "true"}, {"log.date": "relative"}, {"format.pretty": "oneline"}, {"diff.interHunkContext": "20"},
              {"i18n.logOutputEncoding": "UTF-16"})
# `git log` gagal atau memberi peringatan: gitleaks melapor 0 secret
BROKEN = ({"color.ui": "bogus"}, {"diff.algorithm": "bogus"}, {"core.fsyncObjectFiles": "true"}, {"notes.displayRef": "x"})
HARMLESS = ({}, {"color.ui": "auto"}, {"color.ui": "true"}, {"color.ui": "always", "color.diff": "false"},
            {"log.showSignature": "no"}, {"log.showRoot": "yes"}, {"log.date": "iso"}, {"format.pretty": "fuller"},
            {"i18n.logOutputEncoding": "latin1"}, {"diff.noprefix": "false"}, {"core.bigFileThreshold": "1g"}, {"diff.dstPrefix": "w/"})
SHA_HEX = 40
KEY_LINE = 6
RENAMED_FILES = 4
SERVER_LINE = 2   # key server ditulis di baris kedua supaya terbedakan dari key app
SECRETS_PLANTED = 2   # satu di commit pertama, satu di commit kedua


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *IDENTITY, *args], check=True, capture_output=True)


def _user_config(folder: Path, settings: dict[str, str]) -> Path:
    """File setelan git global sementara: perannya persis ~/.gitconfig pemakai."""
    path = folder / "gitconfig"
    path.write_text("")
    for key, value in settings.items():
        subprocess.run(["git", "config", "--file", str(path), key, value], check=True)
    return path


def _signing_args(folder: Path) -> list[str]:
    """Argumen commit bertanda tangan SSH dengan kunci sementara; tanpa ssh-keygen: commit biasa."""
    if not shutil.which("ssh-keygen"):
        return ["-c", "commit.gpgsign=false"]
    key = folder / "sign"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    return ["-c", "gpg.format=ssh", "-c", f"user.signingkey={key}.pub", "-c", "commit.gpgsign=true"]


def _signed_repo(root: Path, signing: list[str]) -> None:
    """Dua commit berisi key berbeda, lalu commit ketiga menghapus keduanya: hanya riwayat git yang memuatnya."""
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    steps = ({"lib/a.dart": f'const awsKey = "{KEY}";\n'}, {"lib/b.dart": f'const awsKey = "{SERVER_KEY}";\n'},
             {"lib/a.dart": "// kosong\n", "lib/b.dart": "// kosong\n"})
    for i, files in enumerate(steps):
        _write(root, {"pubspec.yaml": "name: x\n", **files})
        _git(root, "add", "-A")
        _git(root, *signing, "commit", "-qm", f"c{i}")


def _check_user_settings(gitleaks: Path) -> None:
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys, history.temp_history_dir():
        root = Path(td)
        _signed_repo(root, _signing_args(Path(keys)))
        for settings in HARMFUL:
            config = _user_config(Path(keys), settings)
            before = config.read_bytes()
            with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(config)}):
                found, complete = gitleaks_run.run_history(str(gitleaks), root)
            assert complete and len(found) == SECRETS_PLANTED, f"{settings}: {len(found)} dari {SECRETS_PLANTED} secret"
            assert config.read_bytes() == before, "setelan git pemakai tak boleh berubah"


def _is_blocked(root: Path, config: Path) -> bool:
    """Pemeriksaan menolak saat git mengabaikan nilai aman yang dipaksakan (git < 2.31)."""
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG")}, "GIT_CONFIG_GLOBAL": str(config)}
    with patch.object(git_settings, "git_env", lambda: env):
        return git_settings.settings_problem(root) is not None


def _check_old_git() -> None:
    """git lama + setelan merusak = tidak dicek, bukan 0 secret; setelan biasa tak menghalangi scan."""
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td)
        subprocess.run(["git", "init", "-q", td], check=True)
        for settings in HARMFUL + DISTORTING:
            assert _is_blocked(folder, _user_config(folder, settings)), settings
        for settings in HARMLESS:
            assert not _is_blocked(folder, _user_config(folder, settings)), settings
        bare = _user_config(folder, {})
        bare.write_text("[log]\n\tshowSignature\n")   # tanpa nilai = true
        assert _is_blocked(folder, bare), "kunci tanpa nilai"


def _check_env_merge() -> None:
    """GIT_CONFIG_* milik pemakai (mis. safe.directory di CI) tetap ada; nilai aman ditambahkan sesudahnya."""
    own = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
    with patch.dict(os.environ, own):
        env = git_settings.git_env()
    assert env["GIT_CONFIG_KEY_0"] == "safe.directory" and env["GIT_CONFIG_VALUE_0"] == "*", "milik pemakai tertimpa"
    assert env["GIT_CONFIG_COUNT"] == str(1 + len(git_settings.GIT_SETTINGS)), env["GIT_CONFIG_COUNT"]
    assert env["GIT_CONFIG_KEY_1"] == "color.ui", "nilai aman harus sesudah milik pemakai"


def _check_history_unread(gitleaks: Path) -> None:
    """Riwayat tak terbaca: disebut tidak dicek, file sekarang tetap dilaporkan, secret lama tak dianggap beres."""
    import cli
    import render_source
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys, history.temp_history_dir():
        root = Path(td)
        _signed_repo(root, ["-c", "commit.gpgsign=false"])
        _write(root, {"lib/c.dart": f'const awsKey = "{KEY}";\n'})
        reports = [source_scan.scan(root, gitleaks)]
        for settings in BROKEN:   # tak bisa ditimpa di git mana pun
            with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), settings))}):
                reports.append(source_scan.scan(root, gitleaks))
        diffs = [cli.remember("source", r, merge.secret_items(r), ("com.u", "com.u"), "/r") for r in reports]
    for rep, diff in zip(reports[1:], diffs[1:]):
        gl = rep["gitleaks"]
        assert gl["ran"] is False and gl["history_unread"] and "git log" in gl["reason"], gl
        assert [f["File"] for f in rep["working_tree"]] == ["lib/c.dart"], "file sekarang tetap dipindai"
        assert not diff["fixed"] and not diff["new"] and len(diff["still"]) == SECRETS_PLANTED + 1, diff
        html = render_source.render_source(rep)
        assert "git TIDAK terbaca utuh" in cli.secret_skipped_line(gl), "ringkasan terminal"
        assert "Tidak terbaca oleh scan secret" in html, "pemberitahuan lain tak boleh hilang"
        assert "Riwayat git TIDAK terbaca utuh" in html and "Scan secret TIDAK dijalankan" not in html, "pemberitahuan salah"


def _check_old_git_keeps_secrets(gitleaks: Path) -> None:
    """git lama + setelan yang hanya merusak path / commit: secret yang masih terbaca tetap dilaporkan."""
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys, history.temp_history_dir():
        root = Path(td)
        _signed_repo(root, ["-c", "commit.gpgsign=false"])
        for settings in DISTORTING:
            env = {**os.environ, "GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), settings))}
            with patch.object(git_settings, "git_env", lambda e=env: e), patch.object(
                    gitleaks_run, "git_env", lambda e=env: e), patch.object(git_renames, "git_env", lambda e=env: e):
                rep = source_scan.scan(root, gitleaks)
            assert rep["gitleaks"]["ran"] is False and len(rep["history"]) == SECRETS_PLANTED, (settings, rep)


def _check_git_log_fails() -> None:
    """Rename tak terbaca karena `git log` gagal: temuan tetap temuan app, dengan alasan yang benar."""
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys:
        root = Path(td)
        _app_moved(root, ["-c", "commit.gpgsign=false"])
        partial = [{"RuleID": "aws-access-token", "File": "server/k.js", "StartLine": 1, "Commit": "c1"}]
        layout = source_scan.FlutterLayout(())
        with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), BROKEN[0]))}):
            placed = source_scan._place_history(partial, root, "mobile/", [], layout)
    assert placed == [{**partial[0], "scope_uncertain": True, "renames_unread": True}], placed
    evidence = merge.secret_items({"history": source_scan._tag(placed, layout, "mobile/")})[0]["evidence"]
    assert "perpindahan file tak terbaca" in evidence and "sudah tidak ada di repo" not in evidence, evidence


def _check_rename_limit() -> None:
    """diff.renameLimit pemakai yang kecil tak membuat rename dengan isi berubah hilang."""
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys:
        root = Path(td)
        names = [f"f{i}.dart" for i in range(RENAMED_FILES)]
        _write(root, {f"lib/{n}": "".join(f"// {n} {j}\n" for j in range(FILE_LINES)) for n in names})
        source_scan._git_commit_all(root)
        _write(root, {f"tool/x{n}": (root / "lib" / n).read_text() + "// tambah\n" for n in names})
        for n in names:
            (root / "lib" / n).unlink()
        source_scan._commit(root, "pindah dan ubah")
        with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), {"diff.renameLimit": "1"}))}):
            assert len(git_renames.rename_map(root)) == len(names), git_renames.rename_map(root)


def _check_hidden_by_env(gitleaks: Path) -> None:
    """Commit berisi key yang ditutupi `git replace` tetap ditemukan; GIT_DIFF_OPTS tak menggeser nomor baris."""
    lines = [f"// baris {i}" for i in range(FILE_LINES)]
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _write(root, {"lib/a.dart": "\n".join(lines)})
        source_scan._git_commit_all(root)
        _write(root, {"lib/a.dart": "\n".join([lines[0], "// ubah", *lines[2:5], f'const awsKey = "{KEY}";', *lines[6:]])})
        source_scan._commit(root, "dua bagian berubah")
        with patch.dict(os.environ, {"GIT_DIFF_OPTS": "--unified=5"}):
            assert [f["StartLine"] for f in gitleaks_run.run_history(str(gitleaks), root)[0]] == [KEY_LINE]
        _write(root, {"lib/a.dart": "// kosong"})
        source_scan._commit(root, "hapus key")
        _git(root, "replace", "--graft", "HEAD")   # commit terbaru tampak tanpa induk: commit berisi key tersembunyi
        found, complete = gitleaks_run.run_history(str(gitleaks), root)
    assert complete and [f["StartLine"] for f in found] == [KEY_LINE], found


def _check_moved_and_copied(gitleaks: Path) -> None:
    """File dipindah + diubah dan disalin, semuanya berisi key: hasilnya sama apa pun setelan rename dan awalan path."""
    files = {f"server/{n}.js": "".join(f"// {n}{i} isi {n}\n" for i in range(FILE_LINES)) + f'const awsKey = "{KEY}";\n'
             for n in ("a", "b", "c")}   # isi tiap file berbeda supaya git tak salah memasangkan
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys, history.temp_history_dir():
        root = Path(td)
        _write(root, {"pubspec.yaml": "name: x\n", **files})
        source_scan._git_commit_all(root)
        for n in ("a", "b"):
            (root / f"server/{n}.js").unlink()
            _write(root, {f"lib/{n}.dart": files[f"server/{n}.js"] + f'const awsToken = "{SERVER_KEY}";\n'})
        _write(root, {"server/c.js": files["server/c.js"] + "// ubah\n", "lib/c.dart": files["server/c.js"]})
        source_scan._commit(root, "pindah dan salin")
        normal = gitleaks_run.run_history(str(gitleaks), root)
        assert normal[1] and "lib/c.dart" in {f["File"] for f in normal[0]}, normal
        for settings in ({"diff.renames": "copies"}, {"diff.renameLimit": "1"}, {"diff.srcPrefix": "x/y/"}):
            with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), settings))}):
                assert gitleaks_run.run_history(str(gitleaks), root) == normal, settings


def _check_gitleaks_stops() -> None:
    """Dua cara gitleaks menyatakan berhenti: galat (8.21) dan keluhan di stderr (8.30). Laporan terpotong = kosong."""
    def outcome(code: int, stderr: bytes, text: str) -> tuple[list[dict], bool]:
        done = subprocess.CompletedProcess([], code, b"", stderr)
        with patch.object(gitleaks_run, "too_old", lambda _g: None), patch.object(
                gitleaks_run, "_invoke", lambda *_a: (done, text)), history.temp_history_dir():
            return gitleaks_run.run_history("gl", ".")
    assert outcome(0, b"", "[]") == ([], True)
    assert outcome(1, b"", "[]") == outcome(0, b"ERR git", "") == outcome(1, b"", "[{") == ([], False)


def _check_missing_object(gitleaks: Path) -> None:
    """Isi file lama hilang dari repo rusak, commit terbarunya utuh: riwayat disebut tak terbaca utuh, scan tetap jalan.
    Pola .gitattributes yang tak sah di commit lama juga membuat git memberi peringatan. Clone parsial bukan rusak."""
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _write(root, {"pubspec.yaml": "name: x\n", "lib/a.dart": "// lama\n"})
        source_scan._git_commit_all(root)
        blob = git_renames.git(root, "rev-parse", "HEAD:lib/a.dart").strip()
        for i in range(2):
            _write(root, {"lib/a.dart": f"// baru {i}\n"})
            source_scan._commit(root, "ganti")
        assert source_scan.scan(root, gitleaks)["gitleaks"]["ran"], "repo utuh"
        _git(root, "config", "uploadpack.allowFilter", "true")
        with tempfile.TemporaryDirectory() as clone:
            _git(root, "clone", "-q", "--filter=blob:none", root.as_uri(), f"{clone}/c")
            assert source_scan.scan(Path(clone) / "c", gitleaks)["gitleaks"]["ran"], "clone parsial"
        (root / ".git/objects" / blob[:2] / blob[2:]).unlink()
        assert source_scan.scan(root, gitleaks)["gitleaks"].get("history_unread"), "objek hilang"


def _check_side_branch_ancestry() -> None:
    """Commit di branch yang belum di-merge tetap dikenali leluhurnya."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, {"lib/a.dart": "// isi\n" * 9})
        source_scan._git_commit_all(root)
        _git(root, "branch", "utama")
        _git(root, "checkout", "-q", "-b", "samping")
        _move(root, "lib/a.dart", "tool/a.dart")
        side = git_renames.git(root, "rev-parse", "HEAD").strip()[:git_renames.COMMIT_SHOWN]
        renames = git_renames.rename_map(root)
        _git(root, "checkout", "-q", "utama")
        assert git_renames.ancestry(root, renames)(side) == {side}


def _check_odd_names(gitleaks: Path) -> None:
    """Nama bukan UTF-8: scan jalan, laporan bisa ditulis, rename dan tanda gitignore tetap dikenali."""
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        # \xe9 = huruf e beraksen di Latin-1
        try:
            old, new = os.fsdecode(b"lib/caf\xe9.dart"), os.fsdecode(b"mobile/lib/caf\xe9.dart")
            ignored = os.fsdecode(b"mobile/lib/private/k\xe9.dart")
            _write(root, {"mobile/pubspec.yaml": "name: x\n", ".gitignore": "mobile/lib/private/\n",
                          "server/app.js": "x\n", old: f'const awsKey = "{KEY}";\n'})
        except (OSError, UnicodeError):   # APFS / NTFS menolak nama seperti ini: kasusnya tak bisa terjadi di sana
            print("git_history nama bukan UTF-8 DILEWATI (sistem file menolak namanya)")
            return
        source_scan._git_commit_all(root)
        _move(root, old, new)
        _write(root, {ignored: f'const awsKey = "{SERVER_KEY}";\n', os.fsdecode(b"server/\xe9/.gitattributes"): "*.lock -diff\n"})
        rep = source_scan.scan(root / "mobile", gitleaks)
    json.dumps(rep, ensure_ascii=False).encode()
    assert "server/\ufffd/.gitattributes: *.lock -diff" in rep["gitleaks"]["history_blind"], rep["gitleaks"]
    moved = {(f["File"], f.get("app_path")) for f in rep["history"]}
    assert ("lib/caf\ufffd.dart", "mobile/lib/caf\ufffd.dart") in moved, rep["history"]
    flags = {f["File"]: f.get("gitignored", False) for f in rep["working_tree"]}
    assert flags == {"mobile/lib/caf\ufffd.dart": False, "mobile/lib/private/k\ufffd.dart": True}, flags


def _check_accented_names() -> None:
    """git membungkus nama beraksen dengan tanda kutip (core.quotePath): polanya jadi tak cocok dengan nama asli."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        _write(root, {"docs/k\u00e9y.md": "x\n", "docs/biasa.md": "x\n"})
        source_scan._git_commit_all(root)
        assert source_scan._tracked(root) == ["docs/biasa.md", "docs/k\u00e9y.md"], source_scan._tracked(root)
        _git(root, "update-index", "--add", "--cacheinfo", f"160000,{'1' * SHA_HEX},docs/s\u00fcb")
        assert source_scan.scan_gaps(root) == {"submodules_skipped": ["docs/s\u00fcb"]}, source_scan.scan_gaps(root)


def _app_moved(root: Path, signing: list[str]) -> None:
    """App pindah dari root ke mobile/, lalu server membuat lib/config.dart BARU berisi key-nya sendiri."""
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    _write(root, {"pubspec.yaml": "name: x\n", "lib/config.dart": f'const awsKey = "{KEY}";\n', "server/app.js": "x\n"})
    _git(root, "add", "-A")
    _git(root, *signing, "commit", "-qm", "app di root")
    (root / "mobile").mkdir()
    _git(root, "mv", "pubspec.yaml", "lib", "mobile/")
    _git(root, *signing, "commit", "-qm", "app pindah")
    _write(root, {"lib/config.dart": f'// setelan server\nconst port = 8080;\nconst awsKey = "{SERVER_KEY}";\n'})
    _git(root, "add", "-A")
    _git(root, *signing, "commit", "-qm", "config server")


def _check_reused_path(gitleaks: Path) -> None:
    """Review PR #46: key server di path bekas app yang tak pernah dipindah = di luar app; key lama app tetap critical.
    Hasilnya sama persis di bawah setelan git apa pun."""
    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as keys, history.temp_history_dir():
        root = Path(td)
        _app_moved(root, _signing_args(Path(keys)))
        normal = source_scan.scan(root / "mobile", gitleaks)
        for settings in HARMFUL + DISTORTING:
            with patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(_user_config(Path(keys), settings))}):
                assert source_scan.scan(root / "mobile", gitleaks) == normal, f"laporan berubah karena {settings}"
    assert [(f["File"], f.get("app_path"), f["severity"]) for f in normal["history"]] == [
        ("lib/config.dart", "mobile/lib/config.dart", "critical")], normal["history"]
    assert [(f["File"], f["ships_in_apk"], f["severity"]) for f in normal["outside_app"]["history"]] == [
        ("lib/config.dart", False, "high")], normal["outside_app"]


def _check_odd_app_folder(gitleaks: Path) -> None:
    """Folder app sendiri bernama bukan UTF-8: secret-nya tetap temuan app, laporan bisa ditulis."""
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        try:
            app = os.fsdecode(b"mob\xe9")
            _write(root, {f"{app}/pubspec.yaml": "name: x\n", f"{app}/lib/a.dart": f'const awsKey = "{KEY}";\n',
                          ".gitignore": "private/\n", f"{app}/lib/private/k.dart": f'const awsKey = "{SERVER_KEY}";\n'})
        except (OSError, UnicodeError):
            print("git_history folder app bukan UTF-8 DILEWATI (sistem file menolak namanya)")
            return
        source_scan._git_commit_all(root)
        rep = source_scan.scan(root / app, gitleaks)
    json.dumps(rep, ensure_ascii=False).encode()
    assert not rep["outside_app"]["history"] and not rep["outside_app"]["working_tree"], rep["outside_app"]
    assert {(f["File"], f["ships_in_apk"]) for f in rep["working_tree"]} == {
        ("mob\ufffd/lib/a.dart", True), ("mob\ufffd/lib/private/k.dart", True)}, rep["working_tree"]


def _check_left_lib(gitleaks: Path) -> None:
    """server/ -> lib/ -> tool/ di dalam app: pernah ikut APK. server/ -> tool/ saja: tidak pernah."""
    for app, prefix in (("mobile", "mobile/"), (".", "")):
        with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
            root = Path(td)
            _write(root, {f"{prefix}pubspec.yaml": "name: x\n", "server/app.js": "x\n",
                          "server/k.js": f'const awsKey = "{KEY}";\n',
                          "server/t.js": f'// alat bantu\nconst awsToken = "{SERVER_KEY}";\n'})
            source_scan._git_commit_all(root)
            _move(root, "server/k.js", f"{prefix}lib/k.dart")
            _move(root, f"{prefix}lib/k.dart", f"{prefix}tool/k.dart")
            _move(root, "server/t.js", f"{prefix}tool/t.dart")
            rep = source_scan.scan(root / app, gitleaks)
        ships = {f["File"]: (f["ships_in_apk"], f.get("app_paths")) for f in rep["history"] if f["File"].startswith("server/")}
        assert ships == {"server/k.js": (True, [f"{prefix}lib/k.dart"]), "server/t.js": (False, None)}, (app, ships)
        evidence = " ".join(x["evidence"] for x in merge.secret_items(rep))
        assert f"pernah di-rename ke {prefix}lib/k.dart" in evidence, evidence


def _check_unmerged_move(gitleaks: Path) -> None:
    """Key server masuk lib/ di branch yang belum di-merge: pernah ikut app, walau branch yang dibuka tidak memuatnya."""
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _write(root, {"mobile/pubspec.yaml": "name: x\n", "server/app.js": "x\n", "server/k.js": f'const awsKey = "{KEY}";\n'})
        source_scan._git_commit_all(root)
        _git(root, "branch", "utama")
        _git(root, "checkout", "-q", "-b", "samping")
        _move(root, "server/k.js", "mobile/lib/k.dart")
        _git(root, "checkout", "-q", "utama")
        rep = source_scan.scan(root / "mobile", gitleaks)
    assert [(f["File"], f["ships_in_apk"]) for f in rep["history"]] == [("server/k.js", True)], rep


def _check_unmerged_name(gitleaks: Path) -> None:
    """Rename di branch yang belum di-merge tak mengubah nama sekarang: file server tetap di luar app, dan file lama
    yang asalnya tak pasti tetap dihitung temuan app."""
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _write(root, {"mobile/pubspec.yaml": "name: x\n", "server/app.js": "x\n", "server/k.js": f'const awsKey = "{KEY}";\n',
                      "config/k.txt": f'// lama\nawsKey = "{SERVER_KEY}"\n'})
        source_scan._git_commit_all(root)
        _git(root, "branch", "utama")
        _git(root, "checkout", "-q", "-b", "samping")
        _move(root, "server/k.js", "alat/k.js")
        _move(root, "config/k.txt", "server/k.txt")
        _git(root, "checkout", "-q", "utama")
        (root / "config/k.txt").unlink()
        source_scan._commit(root, "hapus config")
        rep = source_scan.scan(root / "mobile", gitleaks)
    assert [(f["File"], f["severity"]) for f in rep["history"]] == [("config/k.txt", "critical")], rep["history"]
    assert [(f["File"], f["severity"], f.get("app_path")) for f in rep["outside_app"]["history"]] == [
        ("server/k.js", "high", None)], rep["outside_app"]


def _former_app_repo(root: Path, before: str, after: str, leave: str | None) -> None:
    """Key di lib/ dipindah ke `leave` (None = dihapus), app pindah `before` -> `after`, server memakai path lama."""
    lib_key = f"{before}lib/k.dart"
    _write(root, {f"{before}pubspec.yaml": "name: x\n", "server/app.js": "x\n",
                  lib_key: f'const awsKey = "{KEY}";\n', f"{before}lib/main.dart": "// app\n"})
    source_scan._git_commit_all(root)
    if leave:
        _move(root, lib_key, leave)
    else:
        (root / lib_key).unlink()
        source_scan._commit(root, "hapus key")
    (root / after).mkdir(exist_ok=True)
    _git(root, "mv", f"{before}pubspec.yaml", f"{after}pubspec.yaml")
    _git(root, "mv", f"{before}lib", f"{after}lib")
    source_scan._commit(root, "app pindah")
    _write(root, {lib_key: f'// server\nconst awsKey = "{SERVER_KEY}";\n'})
    source_scan._commit(root, "server memakai path lama")


def _check_former_app(gitleaks: Path) -> None:
    """Key pernah di lib/ saat app di folder lama, lalu app pindah: tetap ikut APK. lib/ di folder lama yang dibuat
    server sesudah app pindah: tidak. Berlaku ke dua arah, untuk key yang pindah di dalam app, keluar app, dihapus."""
    for before, after in (("", "mobile/"), ("mobile/", "")):
        for leave in (f"{before}tool/k.dart", "server/k.js", None):
            with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
                _former_app_repo(Path(td), before, after, leave)
                rep = source_scan.scan(Path(td) / after, gitleaks)
            found = rep["history"] + (rep.get("outside_app") or {}).get("history", [])
            by_line = {f["StartLine"]: (f["ships_in_apk"], f["severity"]) for f in found if f["File"] == f"{before}lib/k.dart"}
            assert by_line == {1: (True, "critical"), SERVER_LINE: (False, "high")}, (before, leave, by_line)
            assert "saat app masih di folder lamanya" in merge.secret_items(rep)[0]["evidence"], "alasan IKUT ke APK"


def _check_former_folders() -> None:
    """App pindah dua kali: kedua folder lamanya dikenali; file bernama mirip penanda bukan penanda."""
    to = git_renames.Rename
    renames = {"pubspec.yaml": [to("app/pubspec.yaml", "c1")], "app/pubspec.yaml": [to("mobile/pubspec.yaml", "c2")],
               "contoh-pubspec.yaml": [to("mobile/pubspec.yaml", "c3")], "web/pubspec.yaml": [to("situs/pubspec.yaml", "c4")]}
    assert git_renames.former_apps(renames, "mobile/") == [("app/", "c2"), ("", "c1")]


def _check_follow_order() -> None:
    """Rename yang sudah ada di leluhur commit secret milik file lain; tanpa leluhur terbaca: perilaku lama."""
    follow, to = git_renames.follow_renames, git_renames.Rename
    older = {"c0": {"c0"}, "c1": {"c0", "c1"}, "c2": {"c0", "c1", "c2"}}

    def after(path: str, renames: dict, commit: str) -> str:
        return follow(path, renames, commit, lambda c: frozenset(older.get(c, ())))
    moved = {"lib/a": [to("mobile/lib/a", "c1")]}
    assert after("lib/a", moved, "c0") == "mobile/lib/a" == follow("lib/a", moved), "secret sebelum pindah"
    assert after("lib/a", moved, "c1") == "lib/a" == after("lib/a", moved, "c2"), "file baru di path bekas app"
    assert after("lib/a", moved, "tak-dikenal") == "mobile/lib/a", "clone dangkal: rename tetap diikuti"
    chain = {"a": [to("b", "c2")], "b": [to("c", "c1")]}
    assert after("a", chain, "c0") == "b", "rename kedua lebih tua dari kedatangan file"
    assert follow("a", {"a": [to("b", "c1")], "b": [to("a", "c2")]}) == "a", "bolak-balik tak berputar selamanya"


def run(gitleaks: Path | None) -> None:
    _check_follow_order()
    _check_former_folders()
    _check_accented_names()
    _check_old_git()
    _check_env_merge()
    _check_side_branch_ancestry()
    _check_gitleaks_stops()
    if not gitleaks or not gitleaks.is_file() or gitleaks_run.too_old(str(gitleaks)):
        print("git_history selfcheck: aturan OK, tes repo DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    _check_user_settings(gitleaks)
    _check_history_unread(gitleaks)
    _check_old_git_keeps_secrets(gitleaks)
    _check_git_log_fails()
    _check_missing_object(gitleaks)
    _check_hidden_by_env(gitleaks)
    _check_moved_and_copied(gitleaks)
    _check_rename_limit()
    _check_odd_names(gitleaks)
    _check_odd_app_folder(gitleaks)
    _check_reused_path(gitleaks)
    _check_left_lib(gitleaks)
    _check_former_app(gitleaks)
    _check_unmerged_move(gitleaks)
    _check_unmerged_name(gitleaks)
    print("git_history selfcheck OK")
