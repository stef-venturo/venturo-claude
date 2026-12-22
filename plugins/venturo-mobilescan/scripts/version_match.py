"""Apakah repo = versi APK? Git tag versi APK (kuat) lalu versi di source (lemah): `version:` pubspec untuk repo
Flutter, `versionName` gradle untuk repo native. Hanya baca git lokal."""
from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path

from findings import safe_version

VERSION_NOTE = {
    "sama": "APK dan repo versi yang sama.",
    "repo_lebih_baru": "Repo sudah {ahead} commit di depan tag {tag} (versi APK): temuan 'APK saja' bisa sudah "
                       "diperbaiki di repo, dan temuan 'source saja' bisa belum ada di APK yang dirilis.",
    "repo_lebih_lama": "Repo {behind} commit di belakang tag {tag} (versi APK): perbarui checkout repo dulu.",
    "bercabang": "Repo dan tag {tag} (versi APK) berbeda cabang ({ahead} maju, {behind} mundur): cek checkout repo.",
    "versi_beda": "Versi {label} ({source}) beda dengan APK ({apk}) dan tak ada git tag versi APK. Bisa karena APK "
                  "versi lain, atau versi diisi saat build ({build_hint}). Pastikan sebelum memakai temuan gabungan.",
    "tidak_diketahui": "Versi APK atau {label} tidak terbaca, kecocokan versi tidak bisa dicek.",
}
FLUTTER_WORDS = {"key": "pubspec", "label": "pubspec", "build_hint": "--build-name / CI"}
NATIVE_WORDS = {"key": "version_name", "label": "versionName gradle", "build_hint": "CI / properti Gradle"}


def _source_version(repo: Path, gradle_version: str | None, native: bool) -> tuple[str | None, dict]:
    """(versi di source, kata-kata catatan). Native: `gradle_version` (pubspec di root git monorepo diabaikan)."""
    pub = repo / "pubspec.yaml"
    if native or not pub.is_file():
        return (safe_version(gradle_version) if gradle_version else None), NATIVE_WORDS
    m = re.search(r"^version:\s*([^\s#]+)", pub.read_text(errors="replace"), re.M)
    return (safe_version(m.group(1).strip("'\"").split("+")[0]) if m else None), FLUTTER_WORDS


def _status(tag: str | None, ahead: int | None, behind: int | None, apk: str | None, source: str | None) -> str:
    if tag:
        return ("sama" if not ahead and not behind else "repo_lebih_baru" if not behind
                else "repo_lebih_lama" if not ahead else "bercabang")
    if apk and source:
        return "sama" if apk == source else "versi_beda"
    return "tidak_diketahui"


def version_check(repo: Path, apk_version: str | None, gradle_version: str | None = None,
                  native: bool = False) -> dict:
    """`repo` = folder app Flutter (berisi pubspec.yaml) atau root repo native (`native`, `gradle_version` =
    versionName)."""
    source, words = _source_version(repo, gradle_version, native)
    try:
        tag, ahead, behind = _tag_distance(repo, apk_version)
    except (OSError, subprocess.CalledProcessError):   # git tak ada / repo tanpa commit: jangan buang hasil scan
        tag = ahead = behind = None
    out = {"apk": apk_version, words["key"]: source, "tag": tag, "ahead": ahead, "behind": behind}
    status = _status(tag, ahead, behind, apk_version, source)
    note = VERSION_NOTE[status].format(**{**out, "source": source, **words})
    return {**out, "status": status, "note": note}


def _git_count(repo: Path, rev_range: str) -> int:
    r = subprocess.run(["git", "-C", str(repo), "rev-list", "--count", rev_range],
                       capture_output=True, text=True, check=True)
    return int(r.stdout.strip())


def _tag_distance(repo: Path, apk_version: str | None) -> tuple[str | None, int | None, int | None]:
    """Git tag versi APK (`1.2.0` / `v1.2.0`) + jumlah commit HEAD maju/mundur darinya."""
    for cand in ((apk_version, f"v{apk_version}") if apk_version else ()):
        r = subprocess.run(["git", "-C", str(repo), "rev-parse", "-q", "--verify", f"refs/tags/{cand}"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            return cand, _git_count(repo, f"{cand}..HEAD"), _git_count(repo, f"HEAD..{cand}")
    return None, None, None


def _check_version(repo: Path) -> None:
    """Dipanggil selfcheck source_scan dengan repo Flutter ber-commit."""
    g = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    (repo / "pubspec.yaml").write_text((repo / "pubspec.yaml").read_text() + "version: 1.2.0+5\n")
    assert version_check(repo, "1.2.0")["status"] == "sama" and version_check(repo, "1.3.0")["status"] == "versi_beda"
    assert "Versi pubspec (1.2.0)" in version_check(repo, "1.3.0")["note"], "catatan Flutter tidak berubah"
    assert version_check(Path(tempfile.mkdtemp()), "1.2.0")["status"] == "tidak_diketahui", "bukan repo git -> tak crash"
    subprocess.run(["git", "-C", str(repo), "tag", "v1.2.0"], check=True)
    (repo / "x.txt").write_text("x")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), *g, "commit", "-qm", "y"], check=True)
    vc = version_check(repo, "1.2.0")
    assert (vc["status"], vc["tag"], vc["ahead"]) == ("repo_lebih_baru", "v1.2.0", 1), vc
    _check_native()


def _check_native() -> None:
    """Repo native: versionName gradle sebagai pembanding lemah, kunci JSON `version_name`."""
    with tempfile.TemporaryDirectory() as t:
        vc = version_check(Path(t), "2.1.0", "2.1.0")
        assert (vc["status"], vc["version_name"]) == ("sama", "2.1.0") and "pubspec" not in vc, vc
        beda = version_check(Path(t), "2.2.0", "2.1.0")
        assert beda["status"] == "versi_beda" and "versionName gradle (2.1.0)" in beda["note"], beda
        assert version_check(Path(t), "2.1.0")["status"] == "tidak_diketahui"
        (Path(t) / "pubspec.yaml").write_text("version: 9.9.9\n")   # monorepo: pubspec di root git
        assert version_check(Path(t), "2.1.0", "2.1.0", native=True)["status"] == "sama", "native abaikan pubspec"
