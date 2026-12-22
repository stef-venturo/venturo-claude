"""Library dengan celah dikenal: pubspec.lock (Flutter) dan library Gradle (Android native) dicocokkan dengan
database OSV ekosistem Pub / Maven (offline).

- Database (Pub ~25 KB, Maven ~10 MB) diunduh HANYA lewat `--update-osv`, yang dijalankan setelah user setuju.
  Scan sendiri tidak pernah menghubungi jaringan.
- Belum diunduh / rusak = "tidak dicek", BUKAN aman. Umur > 30 hari = peringatan (advisory baru
  tidak ikut).
- Severity dari skor resmi advisory (CVSS v4 bila ada, lalu v3), bukan penilaian plugin.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
DB_DIR = Path.home() / ".venturo" / "mobilescan-osv"
DB_PATH = DB_DIR / "Pub-all.zip"
MAVEN_DB_PATH = DB_DIR / "Maven-all.zip"
MAX_AGE_DAYS = 30
DOWNLOAD_TIMEOUT = 30            # detik tanpa data masuk (bukan total); gagal = scan jalan tanpa cek library
# batas atas menolak isi aneh: Pub asli ~25 KB, Maven ~10 MB (Des 2026) dan terus bertambah
MAX_DB_BYTES = {"Pub": 5 * 1024 * 1024, "Maven": 40 * 1024 * 1024}
DB_PATHS = {"Pub": DB_PATH, "Maven": MAVEN_DB_PATH}
NON_APK_CAP = "low"   # celah di library tes / alat build tidak bisa diserang lewat APK: severity dibatasi
GHSA_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "LOW": "low"}
_VERSION_RX = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def update_db(ecosystem: str = "Pub", path: Path | None = None) -> dict:
    """Unduh database OSV satu ekosistem. Ditulis ke file sementara lalu dipindah, jadi DB lama tidak rusak bila gagal."""
    path = path or DB_PATHS[ecosystem]
    limit = MAX_DB_BYTES[ecosystem]
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with urllib.request.urlopen(f"{OSV_BASE}/{ecosystem}/all.zip", timeout=DOWNLOAD_TIMEOUT) as r:
            data = r.read(limit + 1)
    except OSError as e:
        return {"ok": False, "reason": f"unduh gagal: {e}"}
    if len(data) > limit:
        return {"ok": False, "reason": "isi unduhan lebih besar dari batas, ditolak"}
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, suffix=".tmp") as t:
        t.write(data)
    tmp = Path(t.name)
    try:
        with zipfile.ZipFile(tmp) as z:
            count = len([n for n in z.namelist() if n.endswith(".json")])
        if not count:   # zip kosong jangan menimpa DB lama lalu terbaca "0 celah = aman"
            return {"ok": False, "reason": "unduhan tidak berisi advisory, database lama dipertahankan"}
        tmp.replace(path)
        return {"ok": True, "path": str(path), "advisories": count}
    except zipfile.BadZipFile:
        return {"ok": False, "reason": "isi unduhan bukan zip yang valid"}
    finally:
        tmp.unlink(missing_ok=True)   # sudah dipindah = tak ada; gagal = dibersihkan


def read_lock(app: Path) -> dict[str, str]:
    """Paket `source: hosted` dari pubspec.lock -> {nama: versi}. Paket git/path tak punya advisory OSV."""
    lock = app / "pubspec.lock"
    if not lock.is_file():
        return {}
    pkgs, name, info = {}, None, {}
    for raw in lock.read_text(errors="replace").splitlines():
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 2 and line.endswith(":"):
            name, info = line[:-1].strip('"'), {}
        elif indent == 4 and name and ":" in line:
            k, v = line.split(":", 1)
            info[k] = v.strip().strip('"')
            if info.get("source") == "hosted" and "version" in info:
                pkgs[name] = info["version"]
        elif indent == 0:
            name = None
    return pkgs


def _ver(v: str) -> tuple:
    """Urutan semver: pre-release lebih rendah dari rilis; bagian angka dibandingkan sebagai angka."""
    m = _VERSION_RX.match(v or "")
    if not m:
        raise ValueError(f"versi tak dikenal: {v!r}")
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0, *((0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), pre_key)


def _in_range(version: str, events: list[dict], key=_ver) -> bool:
    """Event OSV berurutan: introduced membuka rentang, fixed (eksklusif) / last_affected (inklusif) menutup.
    `key` = fungsi urut versi ekosistem (default semver Pub)."""
    v, affected = key(version), False
    for ev in events:
        if "introduced" in ev:
            affected = affected or ev["introduced"] == "0" or v >= key(ev["introduced"])
        elif "fixed" in ev and affected and v >= key(ev["fixed"]):
            affected = False
        elif "last_affected" in ev and affected and v > key(ev["last_affected"]):
            affected = False
    return affected


def _affects(entry: dict, version: str, key=_ver) -> bool:
    if version in (entry.get("versions") or []):
        return True
    return any(_in_range(version, r.get("events", []), key) for r in entry.get("ranges", [])
               if r.get("type") in ("ECOSYSTEM", "SEMVER"))


def _severity(adv: dict) -> tuple[str, dict | None]:
    """Severity resmi advisory: vektor CVSS v4, lalu v3 (dihitung lib cvss), lalu label GHSA."""
    from cvss import CVSS3, CVSS4
    from cvss.exceptions import CVSSError
    from cvss_map import band
    by_type = {s.get("type"): s.get("score") for s in adv.get("severity") or []}
    for kind, cls in (("CVSS_V4", CVSS4), ("CVSS_V3", CVSS3)):
        if by_type.get(kind):
            try:
                c = cls(by_type[kind])
            except CVSSError:   # satu vektor rusak di DB jangan menjatuhkan seluruh scan: coba versi/label lain
                continue
            score = float(c.base_score if kind == "CVSS_V4" else c.scores()[0])
            return band(score), {"vector": by_type[kind], "score": score, "version": kind}
    label = ((adv.get("database_specific") or {}).get("severity") or "").upper()
    return GHSA_LEVEL.get(label, "medium"), None


def _fixed(entry: dict) -> list[str]:
    return sorted({ev["fixed"] for r in entry.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev})


def _load(db: Path, now: float | None) -> tuple[list[dict], int] | dict:
    """(advisory, umur hari) dari zip DB lokal; dict = alasan tidak dicek (belum diunduh / rusak)."""
    if not db.is_file():
        return {"ran": False, "reason": "database OSV belum diunduh (jalankan --update-osv setelah user setuju)",
                "needs_download": True}
    age = int(((now or time.time()) - db.stat().st_mtime) // 86400)
    try:
        with zipfile.ZipFile(db) as z:
            advisories = [json.loads(z.read(n)) for n in z.namelist() if n.endswith(".json")]
        if not all(isinstance(a, dict) for a in advisories):
            raise ValueError("advisory bukan objek JSON")
    except (zipfile.BadZipFile, ValueError, UnicodeDecodeError) as e:   # JSONDecodeError turunan ValueError
        return {"ran": False, "reason": f"database OSV rusak ({e}); unduh ulang dengan --update-osv"}
    return advisories, age


def _match(advisories: list[dict], ecosystem: str, pkgs: dict[str, str], key=_ver) -> tuple[list[dict], set]:
    """(temuan, paket yang versinya tak bisa dibandingkan) untuk {nama paket: versi}."""
    findings, skipped = [], set()
    for adv in advisories:
        if adv.get("withdrawn"):
            continue
        for entry in adv.get("affected", []):
            pkg = entry.get("package") or {}
            name = pkg.get("name")
            if pkg.get("ecosystem") != ecosystem or name not in pkgs:
                continue
            try:
                hit = _affects(entry, pkgs[name], key)
            except (ValueError, TypeError):   # versi tak terbaca: catat, jangan gagalkan seluruh scan
                skipped.add(name)
                continue
            if not hit:
                continue
            sev, cv = _severity(adv)
            findings.append({"package": name, "version": pkgs[name], "id": adv["id"],
                             "summary": adv.get("summary", ""), "severity": sev, "cvss": cv,
                             "fixed": _fixed(entry), "url": f"https://osv.dev/vulnerability/{adv['id']}"})
    return findings, skipped


def _result(checked: int, advisories: list, age: int, findings: list, skipped: set) -> dict:
    return {"ran": True, "checked": checked, "advisories": len(advisories), "db_age_days": age,
            "stale": age > MAX_AGE_DAYS,
            "warning": (f"database OSV berumur {age} hari: advisory baru tidak ikut dicek. "
                        "Unduh ulang dengan --update-osv.") if age > MAX_AGE_DAYS else None,
            "unparsed_versions": sorted(skipped),   # paket yang versinya tak bisa dibandingkan = tidak dicek
            "findings": sorted(findings, key=lambda f: (f["package"], f["version"], f["id"]))}


def scan(app: Path, db: Path = DB_PATH, now: float | None = None) -> dict:
    """Cocokkan pubspec.lock dengan DB lokal. Tidak menyentuh jaringan."""
    pkgs = read_lock(app)
    if not pkgs:
        return {"ran": False, "reason": "pubspec.lock tidak ada atau tanpa paket hosted"}
    loaded = _load(db, now)
    if isinstance(loaded, dict):
        return loaded
    advisories, age = loaded
    findings, skipped = _match(advisories, "Pub", pkgs)
    return _result(len(pkgs), advisories, age, findings, skipped)


def _cap(sev: str) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    return order[min(order.index(sev), order.index(NON_APK_CAP))] if sev in order else sev


def scan_gradle(project, db: Path = MAVEN_DB_PATH, now: float | None = None) -> dict:
    """Library repo Gradle (gradle_libs) dengan DB OSV Maven lokal. Tidak menyentuh jaringan.
    Library yang tidak ikut APK (tes / alat build) tetap dilaporkan, severity dibatasi `NON_APK_CAP`."""
    import gradle_libs
    libs = gradle_libs.collect(project)
    base = {"ecosystem": "Maven", "coverage": libs["coverage"], "lockfiles": libs["lockfiles"],
            "uncertain": [{"package": d.coord, "why": d.why, "location": d.location} for d in libs["uncertain"]]}
    if not libs["deps"]:
        return {**base, "ran": False, "reason": "tidak ada library Maven dengan versi pasti di build file repo ini"}
    loaded = _load(db, now)
    if isinstance(loaded, dict):
        return {**base, **loaded}
    advisories, age = loaded
    findings, skipped = _maven_findings(advisories, libs["deps"])
    return {**base, **_result(len(libs["deps"]), advisories, age, findings, skipped)}


def _advisories_for(advisories: list[dict], names: set[str]) -> list[dict]:
    return [a for a in advisories if any((e.get("package") or {}).get("name") in names for e in a.get("affected") or [])]


def _maven_findings(advisories: list[dict], deps: list) -> tuple[list[dict], set]:
    """Cocokkan per versi unik (satu library bisa muncul dengan beberapa versi); severity non-APK dibatasi."""
    import gradle_libs
    import maven_version
    relevant = _advisories_for(advisories, {d.coord for d in deps})   # saring sekali, dipindai ulang per versi
    by_version: dict[str, list] = {}
    for d in deps:
        by_version.setdefault(d.version, []).append(d)
    findings, skipped = [], set()
    for version, group in by_version.items():
        hits, sk = _match(relevant, "Maven", {d.coord: version for d in group}, maven_version.Key)
        skipped |= sk
        where = {d.coord: d for d in group}
        for f in hits:
            d = where[f["package"]]
            ships = gradle_libs.SCOPE_RANK[d.scope] >= gradle_libs.SCOPE_RANK["unknown"]
            findings.append({**f, "severity": f["severity"] if ships else _cap(f["severity"]),
                             "official_severity": f["severity"], "scope": d.scope,
                             "scope_label": gradle_libs.SCOPE_LABEL[d.scope], "location": d.location})
    return findings, skipped


def _selfcheck() -> None:
    assert _ver("1.0.0-dev.2") < _ver("1.0.0") < _ver("1.0.1") < _ver("1.10.0"), "urutan semver"
    assert _ver("1.0.0-beta.2") < _ver("1.0.0-beta.10"), "pre-release angka dibandingkan sebagai angka"
    ev = [{"introduced": "0"}, {"fixed": "5.0.0"}]
    assert _in_range("4.0.6", ev) and not _in_range("5.0.0", ev) and not _in_range("5.4.0", ev), "fixed eksklusif"
    assert _in_range("2.1.0", [{"introduced": "2.0.0"}, {"last_affected": "2.1.0"}]), "last_affected inklusif"
    bad = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/RUSAK"}], "database_specific": {"severity": "HIGH"}}
    assert _severity(bad) == ("high", None), "vektor rusak -> label GHSA, bukan crash"
    assert not _in_range("1.9.0", [{"introduced": "2.0.0"}, {"fixed": "2.2.0"}]), "sebelum introduced"
    adv = {"id": "GHSA-test", "summary": "x", "severity": [{"type": "CVSS_V3",
           "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}],
           "affected": [{"package": {"ecosystem": "Pub", "name": "dio"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.0.0"}]}]},
                        {"package": {"ecosystem": "npm", "name": "dio"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}
    with tempfile.TemporaryDirectory() as d:
        app, db = Path(d), Path(d) / "db.zip"
        (app / "pubspec.lock").write_text(
            'packages:\n  dio:\n    dependency: "direct main"\n    description:\n      name: dio\n'
            '      url: "https://pub.dev"\n    source: hosted\n    version: "4.0.6"\n'
            '  mine:\n    dependency: "direct main"\n    description:\n      path: "../mine"\n'
            '    source: path\n    version: "1.0.0"\nsdks:\n  dart: ">=3.0.0"\n')
        assert read_lock(app) == {"dio": "4.0.6"}, read_lock(app)
        assert scan(app, db)["needs_download"], "tanpa DB -> tidak dicek, bukan aman"
        with zipfile.ZipFile(db, "w") as z:
            z.writestr("GHSA-test.json", json.dumps(adv))
            z.writestr("GHSA-old.json", json.dumps({**adv, "id": "GHSA-old", "withdrawn": "2024-01-01"}))
        rep = scan(app, db)
        assert [(f["id"], f["severity"], f["fixed"]) for f in rep["findings"]] == [("GHSA-test", "critical", ["5.0.0"])], rep
        assert rep["findings"][0]["cvss"]["score"] == 9.1 and not rep["stale"], rep["findings"][0]["cvss"]
        assert scan(app, db, now=time.time() + 31 * 86400)["stale"], "umur > 30 hari -> peringatan"
        (app / "pubspec.lock").write_text(Path(app / "pubspec.lock").read_text().replace('"4.0.6"', '"5.4.0"'))
        assert scan(app, db)["findings"] == [], "versi sudah diperbaiki -> tidak kena"
        (app / "pubspec.lock").write_text(Path(app / "pubspec.lock").read_text().replace('"5.4.0"', '"weird"'))
        assert scan(app, db)["unparsed_versions"] == ["dio"], "versi aneh tidak boleh menggagalkan scan"
        with zipfile.ZipFile(db, "w") as z:
            z.writestr("x.json", "[1, 2]")
        assert scan(app, db)["ran"] is False, "DB berisi bukan objek -> tidak dicek, bukan crash"
    _check_gradle()
    print("osv selfcheck OK")


def _check_gradle() -> None:
    """OSV Maven: urutan versi Maven, severity library non-APK dibatasi, DB belum ada = tidak dicek (FEI-151)."""
    import gradle_project
    import maven_version
    assert _in_range("1.0.0-alpha02", [{"introduced": "0"}, {"fixed": "1.0.0"}], maven_version.Key), "alpha < rilis"
    assert not _in_range("32.0.0-android", [{"introduced": "0"}, {"fixed": "32.0.0-android"}], maven_version.Key)
    vec = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    adv = lambda i, name, fixed: {"id": i, "summary": i, "severity": [{"type": "CVSS_V3", "score": vec}],  # noqa: E731
                                  "affected": [{"package": {"ecosystem": "Maven", "name": name},
                                                "ranges": [{"type": "ECOSYSTEM",
                                                            "events": [{"introduced": "0"}, {"fixed": fixed}]}]}]}
    with tempfile.TemporaryDirectory() as d:
        r, db = Path(d), Path(d) / "maven.zip"
        (r / "settings.gradle").write_text("include ':app'\n")
        (r / "app").mkdir()
        (r / "app/build.gradle").write_text(
            "apply plugin: 'com.android.application'\ndependencies {\n"
            "  implementation 'org.jsoup:jsoup:1.15.1'\n  testImplementation 'junit:junit:4.12'\n"
            "  implementation 'com.squareup.okhttp3:okhttp:4.12.0'\n  implementation 'x.y:z:${v}'\n}\n")
        project = gradle_project.detect(r)
        rep = scan_gradle(project, db)
        assert rep["needs_download"] and rep["coverage"] == "direct" and rep["uncertain"][0]["package"] == "x.y:z", rep
        with zipfile.ZipFile(db, "w") as z:
            z.writestr("a.json", json.dumps(adv("GHSA-jsoup", "org.jsoup:jsoup", "1.15.3")))
            z.writestr("b.json", json.dumps(adv("GHSA-junit", "junit:junit", "4.13.1")))
            z.writestr("c.json", json.dumps(adv("GHSA-okhttp", "com.squareup.okhttp3:okhttp", "4.9.2")))
        rep = scan_gradle(project, db)
        got = [(f["id"], f["severity"], f["scope"], f["location"]) for f in rep["findings"]]
        assert got == [("GHSA-junit", "low", "dev", "app/build.gradle"),
                       ("GHSA-jsoup", "critical", "apk", "app/build.gradle")], got
        assert rep["checked"] == len(("jsoup", "junit", "okhttp")), rep
        assert rep["findings"][0]["official_severity"] == "critical", rep


if __name__ == "__main__":
    _selfcheck()
