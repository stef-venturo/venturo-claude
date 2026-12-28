"""Selfcheck rename berulang (FEI-161): secret di path yang di-rename lebih dari sekali dan pernah masuk folder app
tetap temuan app; file yang tak pernah masuk folder app tetap di luar app. Repo git sungguhan bila gitleaks ada."""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import git_renames
import gitleaks_run
import history
import merge
import source_scan

PREFIX = "mobile/"
FILE_LINES = 20   # cukup panjang supaya git mengenali rename walau satu baris key ditambah
KEY, SERVER_KEY = "AKIA" + "Z7Q3LPKW4RHN2XVD", "AKIA" + "H7GFDSA2QWERTYUP"   # terpecah: bukan kredensial utuh


def _check_renamed_into() -> None:
    """Semua tujuan rename ditelusuri (cabang, rantai, putaran), hanya yang di folder app dikembalikan."""
    into, to = git_renames.renamed_into, git_renames.Rename
    reused = git_renames.parse_renames(["c1", "\nR100", "lib/a", "mobile/lib/a", "c3", "\nR100", "lib/a", "server/lib/a", ""])
    assert reused == {"lib/a": [("mobile/lib/a", "c1"), ("server/lib/a", "c3")]}, reused
    assert git_renames.follow_renames("lib/a", reused) == "server/lib/a", "nama sekarang = tujuan terakhir"
    assert into("lib/a", reused, PREFIX) == ["mobile/lib/a"], "tujuan pertama tak tertimpa"
    chain = {"tool/a": [to("mobile/lib/a", "c1")], "mobile/lib/a": [to("server/a", "c2")]}
    assert into("tool/a", chain, PREFIX) == ["mobile/lib/a"], "lewat folder app lalu keluar"
    assert into("tool/a", {"tool/a": [to("api/a", "c1")], "api/a": [to("mobile/a", "c2")]}, PREFIX) == ["mobile/a"], "dua langkah"
    loop = {"tool/a": [to("mobile/a", "c1"), to("mobile/b", "c3")], "mobile/a": [to("tool/a", "c2")]}
    assert into("tool/a", loop, PREFIX) == ["mobile/a", "mobile/b"], "rename bolak-balik tak berputar selamanya"
    server = {"server/a": [to("server/b", "c1"), to("server/c", "c3")], "server/b": [to("server/a", "c2")]}
    assert into("server/a", server, PREFIX) == [] == into("lain", server, PREFIX), "tak pernah masuk folder app"
    assert into("x", {"x": [to("mobile2/x", "c1")]}, PREFIX) == [], "nama folder mirip bukan folder app"


def _check_worst_commit() -> None:
    """Secret sama di dua commit: severity laporan = yang terparah, apa pun urutan commit-nya."""
    row = {"RuleID": "aws-access-token", "File": "tool/a", "SecretHash": "f" * gitleaks_run.HASH_HEX, "StartLine": 1}
    rows = [{**row, "Commit": c, **({"app_paths": [p]}), "ships_in_apk": ships, **source_scan.rate_secret(row["RuleID"], ships)}
            for c, p, ships in (("c1", "mobile/tool/a", False), ("c2", "mobile/lib/a", True))]
    for history_rows in (rows, rows[::-1]):
        items = merge.secret_items({"history": history_rows})
        assert [(x["severity"], x["ships_in_apk"], x["commits"]) for x in items] == [("critical", True, ["c1", "c2"])], items


def _check_ancestry(root: Path) -> None:
    """File bernama potongan SHA tak membuat leluhur commit gagal dibaca."""
    renames = git_renames.rename_map(root)
    head = git_renames.git(root, "rev-parse", "HEAD").strip()[:git_renames.COMMIT_SHOWN]
    before = git_renames.ancestry(root, renames)(head)
    (root / head).write_text("x\n")
    assert before and git_renames.ancestry(root, renames)(head) == before, "nama file = SHA"


def _check_commit_order() -> None:
    """Rename yang sudah ada di leluhur commit secret (atau commit itu sendiri) milik file lain; branch paralel ikut."""
    into, to = git_renames.renamed_into, git_renames.Rename
    older = {"c0": {"c0"}, "c1": {"c0", "c1"}, "c2": {"c0", "c1", "c2"}, "side": {"c0", "side"}}

    def after(path: str, renames: dict, commit: str) -> list[str]:
        return into(path, renames, PREFIX, commit, lambda c: frozenset(older.get(c, ())))
    moved = {"lib/a": [to("mobile/lib/a", "c1")]}
    assert after("lib/a", moved, "c0") == ["mobile/lib/a"], "secret sebelum app pindah: milik app"
    assert after("lib/a", moved, "c1") == [] == after("lib/a", moved, "c2"), "secret baru di path bekas app: milik server"
    assert after("lib/a", moved, "side") == ["mobile/lib/a"], "branch paralel: bisa berlaku lewat merge"
    back = {"tool/a": [to("api/a", "c2")], "api/a": [to("mobile/a", "c1")]}
    assert after("tool/a", back, "c0") == [], "rename yang lebih tua dari kedatangan file tak diikuti"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)


def _move(root: Path, src: str, dst: str) -> None:
    (root / dst).parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(root), "mv", src, dst], check=True)
    source_scan._commit(root, f"pindah {src}")


def _reused_path_repo(root: Path) -> None:
    """Contoh review PR #29: key di lib/config.dart, app pindah ke mobile/, key dihapus, lalu lib/config.dart baru
    (milik server, dengan key-nya sendiri) dipindah ke server/. api/ <-> server/ tak pernah menyentuh folder app."""
    _write(root, {"pubspec.yaml": "name: x\n", "lib/config.dart": f'const awsKey = "{KEY}";\n',
                  "api/k.js": f'const awsKey = "{SERVER_KEY}";\n', "server/app.js": "x\n"})
    source_scan._git_commit_all(root)
    (root / "mobile").mkdir()
    subprocess.run(["git", "-C", str(root), "mv", "pubspec.yaml", "mobile/"], check=True)
    _move(root, "lib", "mobile/lib")
    _write(root, {"mobile/lib/config.dart": "const awsKey = '';\n"})
    source_scan._commit(root, "hapus key")
    _write(root, {"lib/config.dart": f'// setelan server\nconst port = 8080;\nconst awsKey = "{SERVER_KEY}";\n'})
    source_scan._commit(root, "config server")
    _move(root, "lib/config.dart", "server/lib/config.dart")
    _move(root, "api/k.js", "server/k.js")
    _move(root, "server/k.js", "api/k.js")
    _move(root, "api/k.js", "server/k2.js")


def _check_repo(gitleaks: Path) -> None:
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _reused_path_repo(root)
        rep = source_scan.scan(root / "mobile", gitleaks)
        _check_ancestry(root)
    assert [f["File"] for f in rep["history"]] == ["lib/config.dart"], rep["history"]
    old = rep["history"][0]
    assert old["app_paths"] == ["mobile/lib/config.dart"] and old["ships_in_apk"] and old["severity"] == "critical", old
    outside = rep["outside_app"]
    assert {f["File"] for f in outside["history"]} == {"api/k.js", "lib/config.dart"}, "key server di path bekas app"
    assert not any(f["ships_in_apk"] or "app_paths" in f for f in outside["history"]), "file server: severity tak naik"
    evidence = merge.secret_items(rep)[0]["evidence"]
    assert "pernah di-rename ke mobile/lib/config.dart" in evidence and "server/lib" not in evidence, evidence


def _check_parallel_branch(gitleaks: Path) -> None:
    """Audit: key ditambah di branch samping selagi main memindah file ke mobile/; sesudah merge key ikut app."""
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                        *args], check=True, capture_output=True)
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        body = "".join(f"const v{i} = {i};\n" for i in range(FILE_LINES))
        _write(root, {"mobile/pubspec.yaml": "name: x\n", "server/app.js": "x\n", "tool/a.js": body})
        source_scan._git_commit_all(root)
        git("branch", "utama")
        git("checkout", "-q", "-b", "samping")
        _write(root, {"tool/a.js": f'{body}const awsKey = "{KEY}";\n'})
        source_scan._commit(root, "key di samping")
        git("checkout", "-q", "utama")
        _move(root, "tool/a.js", "mobile/lib/a.js")
        git("merge", "-q", "--no-edit", "samping")
        _write(root, {"mobile/lib/a.js": body, "tool/a.js": "// alat server\n"})
        source_scan._commit(root, "hapus key, path dipakai lagi")
        _move(root, "tool/a.js", "server/a.js")
        rep = source_scan.scan(root / "mobile", gitleaks)
    assert [(f["File"], f["app_paths"]) for f in rep["history"]] == [("tool/a.js", ["mobile/lib/a.js"])], rep


def _check_back_outside(gitleaks: Path) -> None:
    """Key di server/ pernah masuk mobile/lib/ lalu kembali dan masih ada: temuan app, tak tercatat baru tiap scan."""
    import cli
    with tempfile.TemporaryDirectory() as td, history.temp_history_dir():
        root = Path(td)
        _write(root, {"mobile/pubspec.yaml": "name: x\n", "server/app.js": "x\n",
                      "server/k.js": f'const awsKey = "{KEY}";\n'})
        source_scan._git_commit_all(root)
        _move(root, "server/k.js", "mobile/lib/k.dart")
        _move(root, "mobile/lib/k.dart", "server/k.js")
        rep = source_scan.scan(root / "mobile", gitleaks)
        items = merge.secret_items(rep)
        assert len(items) == 1 and items[0]["ships_in_apk"], items
        assert "masih ada di file ini" in items[0]["evidence"] and "sudah dihapus" not in items[0]["evidence"], items
        assert [f["File"] for f in rep["outside_app"]["working_tree"]] == ["server/k.js"], "file sekarang: di luar app"
        for kind, report in (("source", rep), ("gabungan", merge.merge({"findings": []}, rep))):
            now = items if kind == "source" else report["merged"]
            cli.remember(kind, report, now, ("com.r", "com.r"), "/r")
            again = cli.remember(kind, report, now, ("com.r", "com.r"), "/r")
            assert not again["new"] and not again["fixed"] and again["still"] == [now[0]["id"]], (kind, again)


def run(gitleaks: Path | None) -> None:
    _check_renamed_into()
    _check_commit_order()
    _check_worst_commit()
    if not gitleaks or not gitleaks.is_file() or gitleaks_run.too_old(str(gitleaks)):
        print("rename selfcheck: aturan OK, tes repo DILEWATI (gitleaks tak ada / terlalu lama)")
        return
    _check_repo(gitleaks)
    _check_parallel_branch(gitleaks)
    _check_back_outside(gitleaks)
    print("rename selfcheck OK")
