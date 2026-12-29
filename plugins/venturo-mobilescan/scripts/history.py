"""Riwayat scan per app, disimpan di laptop (bukan di repo): ID temuan tetap, perbandingan dengan
scan sebelumnya, dan ringkasan untuk /mobilescan-status.

Lokasi: ~/.venturo/mobilescan-history/<app>/<jenis>/{last,prev}.json (jenis: apk, ipa, source, gabungan).
Override dengan env MOBILESCAN_HISTORY_DIR (dipakai tes). Hanya stdlib: status bisa dibaca tanpa venv.

  python3 history.py            # status semua app yang pernah di-scan
  python3 history.py testbed    # status + checklist temuan app yang nama/paketnya memuat "testbed"
  python3 history.py --cek F-3a9c1e "izin kamera hanya untuk scan QR"   # tandai dicek aman
  python3 history.py --cek F-3a9c1e --app testbed "..."   # wajib bila ID ada di beberapa app
  python3 history.py --batal-cek F-3a9c1e [--app testbed]
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import html
import io
import json
import os
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path

from ios.common import mask_random

SEV = ("critical", "high", "medium", "low", "info")
STALE_DAYS = 7
ID_HEX = 6           # panjang hash ID temuan (F-xxxxxx)
TWIN_SUFFIX = re.compile(rf"^[A-Z]-[0-9a-f]{{{ID_HEX}}}-\d+$")   # F-xxxxxx-2: kembar yang hanya dibedakan urutan
KIND_LABEL = {"apk": "APK", "ipa": "IPA", "source": "source", "gabungan": "APK+source"}
# nama perangkat yang tak boleh jadi nama file/folder di Windows (juga dengan ekstensi, mis. "nul.app")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def utf8_console() -> None:
    """Windows: output yang dipipe (mis. dibaca Claude) memakai cp1252 dan crash di karakter non-Latin.
    Paksa UTF-8; karakter yang tetap tak bisa dicetak diganti, bukan menggagalkan scan."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def history_dir() -> Path:
    return Path(os.environ.get("MOBILESCAN_HISTORY_DIR") or Path.home() / ".venturo" / "mobilescan-history")


# ---------- ID temuan tetap ----------

def stable_id(prefix: str, category: str | None, location: str | None, title: str | None,
              content: str | None = None) -> str:
    """ID dari aturan + lokasi (kunci yang sama dengan merge.py), bukan dari urutan.
    Angka di judul dibuang: "minSdk 24" lalu "minSdk 26" tetap temuan yang sama. Nomor baris di
    lokasi juga dibuang: baris yang bergeser bukan berarti temuan lama beres dan ada temuan baru.
    content = hash nilai secret (gitleaks_run): secret lain/dirotasi = ID lain, jadi tanda dicek aman
    tak pernah pindah ke secret yang belum dicek."""
    place = re.sub(r":\d+(-\d+)?$", "", location or "")
    key = "|".join((category or "", place, re.sub(r"\d+", "#", title or ""), *([content] if content else [])))
    return f"{prefix}-{hashlib.sha1(key.encode()).hexdigest()[:ID_HEX]}"


def assign_ids(items: list[dict], prefix: str, key, field: str = "id") -> None:
    """ID tetap untuk sekumpulan temuan; key(x) -> (kategori, lokasi, judul[, hash secret]).
    Yang tetap kembar diberi -2, -3 (bergantung urutan) dan tidak bisa ditandai dicek aman (lihat mark)."""
    taken: set[str] = set()
    for x in items:
        x[field] = unique_id(stable_id(prefix, *key(x)), taken)


def unique_id(base: str, taken: set[str]) -> str:
    """Kembar (kategori + lokasi + judul sama) diberi akhiran -2, -3 menurut urutan aturan.
    ponytail: urutan aturan tetap -> ID tetap; kalau kembaran pertama hilang, yang kedua bergeser ID-nya."""
    out, n = base, 1
    while out in taken:
        n += 1
        out = f"{base}-{n}"
    taken.add(out)
    return out


# ---------- simpan + bandingkan ----------

def _now() -> datetime:
    return datetime.now().astimezone()


ENTRY_KEYS = ("kind", "app", "name", "time", "report", "findings")


def _load(path: Path, valid=lambda d: isinstance(d, dict)) -> dict | None:
    """JSON riwayat; rusak atau bentuknya tak dikenal = dianggap belum ada (dengan pesan), bukan crash."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        print(f"  (riwayat {path} tak terbaca: {e}; dianggap belum ada)", file=sys.stderr)
        return None
    if not valid(data):
        print(f"  (riwayat {path} bentuknya tak dikenal; dianggap belum ada)", file=sys.stderr)
        return None
    return data


def _valid_entry(d) -> bool:
    """Semua yang dibaca status/perbandingan ada dan bertipe benar: satu file aneh tak boleh mematikan semua."""
    if not isinstance(d, dict) or any(k not in d for k in ENTRY_KEYS) or not isinstance(d["findings"], list):
        return False
    if not all(isinstance(d[k], str) for k in ("kind", "app", "name", "time", "report")):
        return False
    try:
        datetime.fromisoformat(d["time"])
    except ValueError:
        return False
    seen = d.get("seen") or {}
    if not isinstance(seen, dict) or not all(isinstance(v, dict) for v in seen.values()):
        return False
    found = d["findings"] + [{"id": k, **v} for k, v in seen.items()]
    return all(
        isinstance(f, dict) and all(isinstance(f.get(k), str) for k in ("id", "severity", "title")) for f in found)


def _entry(path: Path) -> dict | None:
    return _load(path, _valid_entry)


def _match_apps(found: list[tuple[Path, dict]], query: str) -> list[tuple[Path, dict]]:
    """Nama/paket yang persis sama didahulukan: `com.acme.todo` tak ikut memilih `com.acme.todo.staging`."""
    q = query.lower()
    exact = [x for x in found if q in (x[1]["app"].lower(), x[1]["name"].lower())]
    return exact or [x for x in found if q in f"{x[1]['app']} {x[1]['name']}".lower()]


def _folder(app: str) -> str:
    """Nama folder aman di Linux/mac/Windows: karakter terlarang jadi _, tanpa titik di ujung, bukan nama perangkat."""
    name = re.sub(r"[^\w.-]+", "_", app).strip("._") or "app"
    return f"_{name}" if name.split(".")[0].upper() in WINDOWS_RESERVED else name


def entry(kind: str, app: str, name: str | None, score: int | None, items: list[dict], report: str) -> dict:
    """Ringkasan satu scan: cukup untuk status + perbandingan, tanpa evidence (tak ada nilai sensitif)."""
    found = [{"id": x["id"], "severity": x["severity"], "title": mask_random(x["title"]),
              "location": mask_random(x["location"]) if x.get("location") else x.get("location")} for x in items]
    return {"kind": kind, "app": app, "name": name or app, "time": _now().isoformat(timespec="seconds"),
            "score": score, "counts": {s: sum(1 for x in found if x["severity"] == s) for s in SEV},
            "report": report, "findings": found}


def is_gitleaks(x: dict) -> bool:
    """Temuan dari gitleaks: APK/source (`source`), IPA (`rule_id` GITLEAKS:...)."""
    return x.get("source") == "gitleaks" or str(x.get("rule_id") or "").startswith("GITLEAKS:")


def _mark_gitleaks(e: dict) -> dict:
    """Tandai temuan dari gitleaks (`gitleaks_ids`, diisi pemanggil) supaya bisa dibawa bila gitleaks tak jalan."""
    ids = set(e.get("gitleaks_ids") or [])
    return {**{k: v for k, v in e.items() if k != "gitleaks_ids"},
            "findings": [{**f, "from_gitleaks": True} if f["id"] in ids else f for f in e["findings"]]}


def _carry_unchecked(e: dict, prev: dict | None) -> dict:
    """Gitleaks tak jalan di scan ini: secret dari scan sebelumnya belum dicek ulang, jadi dibawa
    (bukan beres) sampai ada scan yang menjalankan gitleaks lagi."""
    if not e.get("gitleaks_skipped") or not prev:
        return e
    now = {f["id"] for f in e["findings"]}
    carry = [{**f, "unchecked": True} for f in prev["findings"] if f.get("from_gitleaks") and f["id"] not in now]
    return {**e, "findings": e["findings"] + carry}


def compare(prev: dict | None, cur: dict) -> dict:
    """baru = ada sekarang, tidak ada sebelumnya; beres = ada sebelumnya, hilang sekarang;
    belum dicek ulang = secret yang dibawa karena gitleaks tak jalan (dihitung masih ada)."""
    if not prev:
        return {"previous": None, "new": [], "still": [], "fixed": [], "unchecked": []}
    old = {f["id"]: f for f in prev["findings"]}
    now = {f["id"] for f in cur["findings"]}
    return {"previous": prev["time"],
            "new": [f for f in cur["findings"] if f["id"] not in old],
            "still": [f["id"] for f in cur["findings"] if f["id"] in old],
            "fixed": [f for i, f in old.items() if i not in now], "unchecked": _unchecked_ids(cur)}


def _unchecked_ids(e: dict) -> list[str]:
    return [f["id"] for f in e["findings"] if f.get("unchecked")]


def _seen(e: dict | None) -> dict:
    """Semua temuan yang pernah muncul untuk app + jenis ini (id -> severity/judul); riwayat lama: temuannya saja."""
    if not e:
        return {}
    return e.get("seen") or {f["id"]: {k: v for k, v in f.items() if k not in ("id", "unchecked")} for f in e["findings"]}


def _forget(prev: dict | None, ids: set[str]) -> dict | None:
    """Temuan yang pindah ke luar cakupan (mis. secret monorepo di luar folder app) dilupakan dari scan
    sebelumnya: bukan "beres" (masih ada), juga bukan temuan app lagi."""
    if not prev or not ids:
        return prev
    return {**prev, "findings": [f for f in prev["findings"] if f["id"] not in ids],
            "seen": {k: v for k, v in (prev.get("seen") or {}).items() if k not in ids}}


def _legacy_renames(prev: dict | None, legacy_ids: dict[str, str]) -> dict[str, str]:
    """ID lama -> ID baru (`legacy_ids` = ID baru -> ID menurut rumus sebelum upgrade, diisi pemanggil),
    untuk temuan lama yang tak dikenal dengan ID barunya."""
    if not prev:
        return {}
    old = {f["id"] for f in prev["findings"]} | set(prev.get("seen") or {})
    return {legacy: new for new, legacy in legacy_ids.items() if legacy in old and new not in old}


def _mark_no_mark(e: dict) -> dict:
    """Tandai temuan yang tak boleh dicek aman (`no_mark_ids`, diisi pemanggil); disimpan di riwayat."""
    ids = set(e.get("no_mark_ids") or [])
    return {**{k: v for k, v in e.items() if k != "no_mark_ids"},
            "findings": [{**f, "no_mark": True} if f["id"] in ids else f for f in e["findings"]]}


def _renamed(prev: dict | None, ren: dict[str, str]) -> dict | None:
    """Riwayat dengan ID lama diganti ID baru: temuan yang sama tak tercatat beres + baru setelah upgrade.
    dicek.json SENGAJA tidak ikut: ID lama tak membuktikan nilai mana yang dulu dicek (mis. semua key PEM
    dulu ber-ID sama), jadi temuannya kembali "belum dicek" satu kali."""
    if not prev or not ren:
        return prev
    seen = {"seen": {ren.get(k, k): v for k, v in prev["seen"].items()}} if prev.get("seen") else {}
    return {**prev, "findings": [{**f, "id": ren.get(f["id"], f["id"])} for f in prev["findings"]], **seen}


def record(e: dict) -> dict:
    """Simpan scan ini sebagai last.json (yang lama jadi prev.json), kembalikan perbandingannya.
    `seen` dibawa terus supaya temuan yang sudah beres tetap terlihat di checklist status.
    Gagal menulis tak boleh menggagalkan scan: laporan tetap jadi, perbandingan dikosongkan."""
    d = history_dir() / _folder(e["app"]) / e["kind"]
    last = d / "last.json"
    raw = _entry(last)
    renamed = _renamed(raw, _legacy_renames(raw, e.get("legacy_ids") or {}))
    prev = _forget(renamed, set(e.get("moved_ids") or []))
    e = {k: v for k, v in e.items() if k not in ("moved_ids", "legacy_ids")}
    e = _carry_unchecked(_mark_gitleaks(_mark_no_mark(e)), prev)
    e = {**e, "seen": {**_seen(prev), **_seen({"findings": e["findings"]})}}
    tmp = d / "last.json.tmp"
    try:
        d.mkdir(parents=True, exist_ok=True)
        old = None
        if prev:   # ID lama dipetakan: prev.json ikut memakai ID baru, supaya tanda (baru) di status tak salah
            old = last.read_bytes() if renamed is raw else json.dumps(renamed, indent=1, ensure_ascii=False).encode()
        # tulis dulu, baru tukar: gagal di mana pun tak menghapus last.json, dan prev.json baru diganti
        # SETELAH last.json berhasil (kalau tidak, perbandingan berikutnya memakai basis yang salah)
        tmp.write_text(json.dumps(e, indent=1, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, last)
    except OSError as err:
        tmp.unlink(missing_ok=True)
        print(f"  (riwayat scan tak tersimpan di {d}: {err}; perbandingan dilewati)", file=sys.stderr)
        return {**compare(None, e), "error": str(err)}
    if old is not None:   # last.json sudah tersimpan: perbandingan tetap dilaporkan walau prev.json gagal
        prev_tmp = d / "prev.json.tmp"
        try:
            prev_tmp.write_bytes(old)
            os.replace(prev_tmp, d / "prev.json")
        except OSError as err:
            prev_tmp.unlink(missing_ok=True)
            print(f"  (prev.json tak tersimpan di {d}: {err}; tanda (baru) di status bisa kurang tepat)", file=sys.stderr)
    return compare(prev, e)


# ---------- tampilan ----------

def _age(time: str, now: datetime) -> tuple[str, bool]:
    t = datetime.fromisoformat(time)
    days = (now.date() - t.astimezone(now.tzinfo).date()).days
    text = "hari ini" if days <= 0 else "kemarin" if days == 1 else f"{days} hari lalu"
    return text, days > STALE_DAYS


# ---------- checklist: belum / dicek aman / beres ----------

CHECKED_FILE = "dicek.json"   # per app (semua jenis scan), isinya keputusan manusia: id -> alasan + waktu


def checklist(e: dict, checked: dict, prev: dict | None) -> list[dict]:
    """Semua temuan yang pernah muncul: beres = hilang di scan terakhir (menang atas dicek aman),
    dicek = masih muncul tapi sudah dinyatakan aman oleh orang, belum = sisanya."""
    now = {f["id"] for f in e["findings"]}
    unchecked = set(_unchecked_ids(e))
    old = set(_seen(prev)) if prev else now
    out = []
    for i, f in _seen(e).items():
        state = "beres" if i not in now else "dicek" if i in checked else "belum"
        out.append({"id": i, **f, "state": state, "new": i not in old, "unchecked": i in unchecked,
                    "reason": checked.get(i, {}).get("reason") if state == "dicek" else None})
    order = {"belum": 0, "dicek": 1, "beres": 2}
    return sorted(out, key=lambda x: (order[x["state"]], SEV.index(x["severity"]) if x["severity"] in SEV else 9))


def status_row(e: dict, items: list[dict], now: datetime) -> str:
    score = f"{e['score']}" if e.get("score") is not None else "tanpa skor"
    left = [x for x in items if x["state"] == "belum"]
    counts = ", ".join(f"{k} {s}" for s in SEV[:4] if (k := sum(1 for x in left if x["severity"] == s)))
    n = {s: sum(1 for x in items if x["state"] == s) for s in ("beres", "dicek")}
    age, stale = _age(e["time"], now)
    if stale:
        age += f" (sudah lebih dari {STALE_DAYS} hari, scan ulang)"
    return (f"{e['name']} [{KIND_LABEL.get(e['kind'], e['kind'])}] {score} | sisa {len(left)} dari {len(items)}"
            f"{f' ({counts})' if counts else ''} | {n['beres']} beres, {n['dicek']} dicek aman | {age}")


UNCHECKED_NOTE = " (belum dicek ulang: scan secret tidak jalan atau tidak lengkap)"
MARK = {"belum": "[ ] belum      ", "dicek": "[v] dicek aman ", "beres": "[x] beres      "}


def item_line(x: dict) -> str:
    extra = (" (baru)" if x["new"] and x["state"] == "belum" else f" (alasan: {x['reason']})" if x["reason"] else ""
             ) + (UNCHECKED_NOTE if x.get("unchecked") and x["state"] == "belum" else "")
    where = f" [{x['location']}]" if x.get("location") else ""
    return f"    {MARK[x['state']]} {x['id']:<10} {x['severity']:<8} {x['title']}{where}{extra}"


def status_lines(query: str | None = None, now: datetime | None = None) -> list[str]:
    """Satu baris per app per jenis scan; dengan nama app, ditambah checklist tiap temuan.
    App yang tak ada di riwayat = "belum di-scan", BUKAN aman."""
    now = now or _now()
    rows = []
    for last in sorted(history_dir().glob("*/*/last.json")):
        e = _entry(last)
        if not e or (query and query.lower() not in f"{e['app']} {e['name']}".lower()):
            continue
        items = checklist(e, _checked(last.parent.parent / CHECKED_FILE) or {}, _entry(last.with_name("prev.json")))
        rows.append(status_row(e, items, now))
        rows += [item_line(x) for x in items] if query else []
        rows.append(f"    laporan: {e['report']}")
    if rows:
        return rows
    return [f"{query}: belum di-scan" if query else "Belum ada app yang di-scan."]


def mark(finding_id: str, reason: str | None, app: str | None = None) -> str:
    """Tandai temuan dicek aman (reason terisi) atau batalkan (reason None) di SATU app.
    ID tidak memuat nama app (temuan umum seperti allowBackup sama ID-nya di banyak app), jadi bila ID
    ada di beberapa app, app wajib dipilih: alasan aman di satu app belum tentu berlaku di app lain.
    Hanya mengubah checklist status; laporan dan skor scan tidak berubah."""
    if reason is not None and not reason.strip():
        raise ValueError("alasan wajib diisi: kenapa temuan ini aman?")
    folder = _markable_folder(finding_id, app) if reason is not None else _one_app(finding_id, app)
    path = folder / CHECKED_FILE
    old = _checked(path)
    if old is None and path.exists():   # jangan timpa: semua tanda dicek aman lain akan hilang
        raise ValueError(f"{path} rusak; perbaiki atau hapus file itu dulu")
    checked = {k: v for k, v in (old or {}).items() if k != finding_id}
    if reason is not None:
        checked[finding_id] = {"reason": reason.strip(), "time": _now().isoformat(timespec="seconds")}
    path.write_text(json.dumps(checked, indent=1, ensure_ascii=False), encoding="utf-8")
    return (f"{finding_id} ditandai dicek aman di {folder.name}" if reason is not None
            else f"{finding_id} kembali belum dicek di {folder.name}")


def _markable_folder(finding_id: str, app: str | None) -> Path:
    """Folder app untuk menandai dicek aman. Ditolak bila tandanya bisa menutupi temuan lain: kembar (-2, -3,
    dicek sebelum mencari app) dan temuan yang ditandai scanner `no_mark` (key PEM tak terbaca utuh)."""
    if TWIN_SUFFIX.search(finding_id):
        raise ValueError(f"{finding_id} adalah temuan kembar yang hanya dibedakan urutan; tandanya bisa pindah ke "
                         "temuan lain saat kode berubah, jadi tidak bisa ditandai dicek aman. Bereskan temuannya.")
    folder = _one_app(finding_id, app)
    if any((_seen(_entry(p)).get(finding_id) or {}).get("no_mark") for p in folder.glob("*/last.json")):
        raise ValueError(f"{finding_id} memuat key PEM yang isinya tak terbaca utuh; ID-nya tak mengikuti nilai key, "
                         "jadi tandanya bisa menutupi key lain yang belum dicek. Tidak bisa ditandai dicek aman: "
                         "bereskan temuannya.")
    return folder


def _checked(path: Path) -> dict | None:
    return _load(path, lambda d: isinstance(d, dict) and all(isinstance(v, dict) for v in d.values()))


def _apps_named(app: str | None) -> list:
    """(folder, entri) semua app di riwayat, atau yang cocok dengan `app`; disebut tapi tak ada = error."""
    found = [(p.parent.parent, e) for p in history_dir().glob("*/*/last.json") if (e := _entry(p))]
    if not app:
        return found
    chosen = _match_apps(found, app)
    if not chosen:
        raise ValueError(f"app '{app}' tidak ada di riwayat scan (cek nama di /mobilescan-status)")
    return chosen


def _one_app(finding_id: str, app: str | None) -> Path:
    """Folder riwayat satu-satunya app yang memuat ID itu.
    `app` dicocokkan ke SEMUA app dulu (persis didahulukan); app yang disebut tapi tak punya ID itu
    = error, bukan pindah diam-diam ke app lain yang namanya mirip."""
    apps = sorted({folder for folder, e in _apps_named(app) if finding_id in _seen(e)})
    if not apps:
        where = f" app '{app}'" if app else " mana pun"
        raise ValueError(f"{finding_id} tidak ada di riwayat scan{where} (cek ID di /mobilescan-status <app>)")
    if len(apps) > 1:
        raise ValueError(f"{finding_id} ada di beberapa app ({', '.join(a.name for a in apps)}); pilih satu: "
                         f"--cek {finding_id} --app <nama app> \"<alasan>\"")
    return apps[0]


def html_block(diff: dict | None) -> str:
    """Blok kecil di atas laporan HTML: apa yang berubah dibanding scan sebelumnya."""
    if not diff or not diff.get("previous"):
        return ""
    esc = html.escape
    when = esc(diff["previous"][:16].replace("T", " "))

    def items(fs: list[dict]) -> str:
        return "".join(f'<li>{esc(f["title"])} ({esc(f["severity"])}, {esc(f["id"])})</li>' for f in fs)

    parts = [f'<div class="notice"><b>Dibanding scan sebelumnya ({when}).</b> '
             f'{len(diff["new"])} baru, {len(diff["fixed"])} beres, {len(diff["still"])} masih ada.']
    if diff["new"]:
        parts.append(f"<br>Baru:<ul>{items(diff['new'])}</ul>")
    if diff["fixed"]:
        parts.append(f"<br>Beres:<ul>{items(diff['fixed'])}</ul>")
    if diff.get("unchecked"):
        parts.append(f"<br>{len(diff['unchecked'])} secret belum dicek ulang: scan secret tidak jalan atau tidak lengkap di scan ini, "
                     "jadi secret dari scan sebelumnya tetap dihitung masih ada.")
    return "".join(parts) + "</div>"


class temp_history_dir:
    """Riwayat di folder sementara (tes), env lama dikembalikan setelahnya."""
    def __enter__(self) -> str:
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self._old = os.environ.get("MOBILESCAN_HISTORY_DIR")
        os.environ["MOBILESCAN_HISTORY_DIR"] = self._tmp.name
        return self._tmp.name

    def __exit__(self, *exc) -> None:
        if self._old is None:
            del os.environ["MOBILESCAN_HISTORY_DIR"]
        else:
            os.environ["MOBILESCAN_HISTORY_DIR"] = self._old
        self._tmp.cleanup()


def _selfcheck() -> None:
    with temp_history_dir():
        assert stable_id("F", "C", "L", "minSdk 24") == stable_id("F", "C", "L", "minSdk 26"), "angka judul diabaikan"
        assert stable_id("F", "C", "L", "a") != stable_id("F", "C", "L2", "a"), "lokasi beda -> ID beda"
        assert stable_id("S", "r", "lib/a.dart:3", "k") == stable_id("S", "r", "lib/a.dart:9", "k"), \
            "baris bergeser -> ID sama (bukan beres + baru)"
        assert stable_id("S", "r", "lib/a.dart:3", "k") != stable_id("S", "r", "lib/b.dart:3", "k")
        taken: set[str] = set()
        assert [unique_id("F-x", taken) for _ in range(3)] == ["F-x", "F-x-2", "F-x-3"]
        assert status_lines("testbed") == ["testbed: belum di-scan"], "belum pernah scan != aman"
        a = {"id": "F-a", "severity": "high", "title": "A", "location": "lib/a.dart:3"}
        b = {"id": "F-b", "severity": "low", "title": "B"}
        c = {"id": "F-c", "severity": "critical", "title": "C"}
        first = record(entry("apk", "com.x.testbed", "Testbed", 70, [a, b], "/r.html"))
        assert first["previous"] is None
        second = record(entry("apk", "com.x.testbed", "Testbed", 50, [b, c], "/r.html"))
        assert ([f["id"] for f in second["new"]], second["still"], [f["id"] for f in second["fixed"]]) == (
            ["F-c"], ["F-b"], ["F-a"]), second
        assert "1 baru" in html_block(second) and html_block(first) == "", "blok hanya bila ada scan sebelumnya"
        row = status_lines("testbed")[0]
        assert row == "Testbed [APK] 50 | sisa 2 dari 3 (1 critical, 1 low) | 1 beres, 0 dicek aman | hari ini", row
        later = _now() + timedelta(days=STALE_DAYS + 1)
        assert "scan ulang" in status_lines("TESTBED", later)[0], "hasil lama ditandai"
        assert len(status_lines()) == 2 and status_lines("lain") == ["lain: belum di-scan"]
        # scan ulang tanpa perubahan: yang sudah beres TETAP terlihat beres (bukan hilang dari status)
        record(entry("apk", "com.x.testbed", "Testbed", 50, [b, c], "/r.html"))
        assert "sisa 2 dari 3 (1 critical, 1 low) | 1 beres" in status_lines("testbed")[0], status_lines("testbed")
        assert "dicek aman di com.x.testbed" in mark("F-b", "izin kamera hanya untuk scan QR")
        lines = status_lines("testbed")
        assert "sisa 1 dari 3 (1 critical) | 1 beres, 1 dicek aman" in lines[0], lines
        assert [ln.split()[:2] for ln in lines[1:4]] == [["[", "]"], ["[v]", "dicek"], ["[x]", "beres"]], lines
        assert "alasan: izin kamera hanya untuk scan QR" in lines[2], lines
        assert "C [" not in lines[1] and lines[3].endswith("A [lib/a.dart:3]"), "lokasi tampil bila ada"
        assert len(status_lines()) == 2, "tanpa nama app: ringkasan saja, tanpa checklist"
        # temuan muncul lagi setelah beres -> kembali belum; temuan dicek yang lalu beres -> beres
        record(entry("apk", "com.x.testbed", "Testbed", 50, [a, c], "/r.html"))
        app = history_dir() / "com.x.testbed"
        states = {x["id"]: x["state"] for x in checklist(
            _load(app / "apk" / "last.json"), _load(app / CHECKED_FILE), _load(app / "apk" / "prev.json"))}
        assert states == {"F-a": "belum", "F-b": "beres", "F-c": "belum"}, states
        assert "kembali belum dicek" in mark("F-b", None)
        _selfcheck_robust(app, a, c)
        _expect_error(mark, "F-zzz", "x", must="tidak ada")
        _expect_error(mark, "F-a", "  ", must="alasan wajib")
        assert _folder("com.x/../y") == "com.x_.._y" and _folder("待办") == "待办", "aman untuk nama folder"
        assert [_folder(n) for n in ("con", "NUL.app", "com1", "console", "a:b*c?")] == [
            "_con", "_NUL.app", "_com1", "console", "a_b_c"], "nama terlarang Windows"
    print("history selfcheck OK")


def _expect_error(fn, *args, must: str, **kw) -> None:
    try:
        fn(*args, **kw)
    except ValueError as err:
        assert must in str(err), err
        return
    raise AssertionError(f"harus ditolak ({must}): {args}")


def _selfcheck_robust(app: Path, a: dict, c: dict) -> None:
    """Tanda dicek per app + file riwayat rusak tidak menggagalkan scan atau menghapus keputusan orang."""
    # ID sama di dua app: wajib pilih app, dan tanda hanya masuk ke app itu
    record(entry("apk", "com.y.other", "Other", 80, [c], "/o.html"))
    _expect_error(mark, "F-c", "x", must="--app")
    assert "di com.y.other" in mark("F-c", "aman di other", app="other")
    assert _load(app / CHECKED_FILE) == {} and "F-c" in _load(history_dir() / "com.y.other" / CHECKED_FILE)
    # dicek.json rusak tidak ditimpa (tanda lain akan hilang)
    (app / CHECKED_FILE).write_text("{rusak", encoding="utf-8")
    _expect_error(mark, "F-a", "x", must="rusak")
    assert (app / CHECKED_FILE).read_text(encoding="utf-8") == "{rusak"
    # last.json berbentuk aneh: dianggap belum ada, bukan crash; ditulis ulang tanpa sisa .tmp
    (app / "apk" / "last.json").write_text('["bukan", "riwayat"]', encoding="utf-8")
    assert record(entry("apk", "com.x.testbed", "Testbed", 50, [a], "/r.html"))["previous"] is None
    assert _entry(app / "apk" / "last.json") and not (app / "apk" / "last.json.tmp").exists()
    (app / "apk" / "last.json").write_text('{"app": "x"}', encoding="utf-8")
    assert status_lines("testbed") == ["testbed: belum di-scan"], "kunci hilang -> lewati, bukan KeyError"
    good = json.loads(json.dumps(entry("apk", "com.x.testbed", "Testbed", 50, [a], "/r.html")))
    for broken in ({**good, "time": "kemarin"}, {**good, "time": None}, {**good, "findings": [{"title": "t"}]}):
        (app / "apk" / "last.json").write_text(json.dumps(broken), encoding="utf-8")
        assert status_lines("testbed") == ["testbed: belum di-scan"], f"isi rusak dilewati, bukan crash: {broken}"
    _selfcheck_review27(c)


def _selfcheck_review27(c: dict) -> None:
    """Review PR #27: nama app persis didahulukan, ID kembar tak bisa ditandai, --app di mana saja, spasi HTML."""
    for pkg in ("com.acme.todo", "com.acme.todo.staging"):
        record(entry("apk", pkg, pkg, 80, [c], "/t.html"))
    assert "di com.acme.todo\n" in mark("F-c", "aman di todo", app="com.acme.todo") + "\n", "nama persis menang"
    _expect_error(mark, "F-abc123-2", "x", must="kembar")
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--cek", "F-c", "izin kamera untuk QR", "--app", "com.acme.todo.staging"]) == 0
    saved = _load(history_dir() / "com.acme.todo.staging" / CHECKED_FILE)
    assert saved["F-c"]["reason"] == "izin kamera untuk QR", "--app di akhir tak ikut masuk alasan"
    assert "</b> 1 baru" in html_block({"previous": "2026-12-14T10:00", "new": [c], "fixed": [], "still": []})
    _selfcheck_review27b()


def _selfcheck_review27b() -> None:
    """Review kedua PR #27: tanda menempel ke nilai secret, regex kembar, --app tak pindah app, seen rusak."""
    from unittest import mock
    k = ("MSTG-STORAGE-1", "assets/.env:2", "Kemungkinan secret (generic-api-key)")
    assert stable_id("S", *k, "h1") == stable_id("S", k[0], "assets/.env:9", k[2], "h1"), "baris geser, nilai sama"
    assert stable_id("S", *k, "h1") != stable_id("S", *k, "h2"), "nilai dirotasi -> ID baru, tanda tak ikut"
    digits = {"id": "F-156265", "severity": "low", "title": "D"}
    record(entry("apk", "com.digits", "Digits", 90, [digits], "/d.html"))
    assert "dicek aman" in mark("F-156265", "ok"), "ID heksa angka semua bukan kembar"
    only = {"id": "F-0ddba1", "severity": "low", "title": "O"}
    record(entry("apk", "com.acme.todo.staging", "com.acme.todo.staging", 80, [only], "/t.html"))
    _expect_error(mark, "F-0ddba1", "x", app="com.acme.todo", must="tidak ada di riwayat scan app")
    _expect_error(mark, "F-0ddba1", "x", app="com.tidak.ada", must="tidak ada di riwayat scan (cek nama")
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--cek", "F-0ddba1", "--app", "com.acme.todo.staging", "--", "-n/a"]) == 0, "alasan diawali -"
    d = history_dir() / "com.digits" / "apk"
    good = json.loads((d / "last.json").read_text(encoding="utf-8"))
    for seen in ({"F-156265": "x"}, ["F-156265"]):
        (d / "last.json").write_text(json.dumps({**good, "seen": seen}), encoding="utf-8")
        assert not any(r.startswith("Digits [APK]") for r in status_lines("digits")), f"seen rusak dilewati: {seen}"
    (d / "last.json").write_text(json.dumps(good), encoding="utf-8")
    real_replace = os.replace
    record(entry("apk", "com.digits", "Digits", 90, [digits], "/d.html"))   # supaya prev.json ada
    before = {n: (d / n).read_bytes() for n in ("last.json", "prev.json")}

    def fail_on_last(src, dst):   # pindah ke prev.json boleh, menulis last.json gagal
        if str(dst).endswith("prev.json"):
            return real_replace(src, dst)
        raise OSError("disk penuh")
    with mock.patch("os.replace", side_effect=fail_on_last):
        assert record(entry("apk", "com.digits", "Digits", 90, [digits], "/d.html")).get("error")
    after = {n: (d / n).read_bytes() for n in ("last.json", "prev.json")}
    other = {"id": "F-0ther1", "severity": "low", "title": "O2"}

    def fail_on_prev(src, dst):   # last.json boleh, prev.json gagal (mis. file terkunci di Windows)
        if str(dst).endswith("prev.json"):
            raise OSError("terkunci")
        return real_replace(src, dst)
    with mock.patch("os.replace", side_effect=fail_on_prev):
        diff = record(entry("apk", "com.digits", "Digits", 90, [digits, other], "/d.html"))
    assert [f["id"] for f in diff["new"]] == ["F-0ther1"] and not (d / "prev.json.tmp").exists(), diff
    assert after == before and not (d / "last.json.tmp").exists(), "gagal di tengah: last/prev utuh, tanpa sisa .tmp"


def _selfcheck_moved() -> None:
    """Monorepo (review FEI-125): secret yang kini di luar folder app tidak tercatat "beres" (masih ter-commit)."""
    app = {"id": "S-a", "severity": "high", "title": "Secret app", "source": "gitleaks"}
    out = {"id": "S-b", "severity": "high", "title": "Secret server/", "source": "gitleaks"}
    with temp_history_dir():
        record(entry("source", "com.m", "M", None, [app, out], "/r"))
        diff = record({**entry("source", "com.m", "M", None, [app], "/r"), "moved_ids": ["S-b"]})
        assert not diff["fixed"] and diff["still"] == ["S-a"], diff
        assert not any("S-b" in ln for ln in status_lines("com.m")), "pindah ke luar app: tidak tampil beres"
        gone = record(entry("source", "com.m", "M", None, [], "/r"))
        assert [f["id"] for f in gone["fixed"]] == ["S-a"], "secret app yang benar-benar hilang tetap beres"
    print("history moved OK")


def _selfcheck_unchecked() -> None:
    """Gitleaks tak jalan (--no-gitleaks / biner tak ada): secret scan sebelumnya "belum dicek ulang", bukan beres."""
    sec = {"id": "S-1", "severity": "high", "title": "Secret", "location": "lib/k.dart", "source": "gitleaks"}
    ios = {"id": "F-i", "severity": "medium", "title": "Secret iOS", "rule_id": "GITLEAKS:generic-api-key"}
    cfg = {"id": "F-1", "severity": "low", "title": "Config", "source": "androguard"}
    gone = {"id": "F-2", "severity": "low", "title": "Config lama", "source": "androguard"}
    first = [sec, ios, cfg, gone]
    with temp_history_dir():
        record({**entry("source", "com.x", "X", None, first, "/r"), "gitleaks_ids": [x["id"] for x in first if is_gitleaks(x)]})
        diff = record({**entry("source", "com.x", "X", None, [cfg], "/r"), "gitleaks_skipped": True})
        assert [f["id"] for f in diff["fixed"]] == ["F-2"], "hanya temuan non-gitleaks yang bisa beres"
        assert sorted(diff["unchecked"]) == ["F-i", "S-1"] and "S-1" in diff["still"], diff
        assert "belum dicek ulang" in html_block(diff), "laporan HTML menyebut yang belum dicek ulang"
        lines = status_lines("com.x")
        assert "sisa 3 dari 4" in lines[0] and any("S-1" in ln and "belum dicek ulang" in ln for ln in lines), lines
        again = record({**entry("source", "com.x", "X", None, [cfg], "/r"), "gitleaks_skipped": True})
        assert sorted(again["unchecked"]) == ["F-i", "S-1"] and not again["fixed"], "dibawa terus sampai dicek ulang"
        full = record(entry("source", "com.x", "X", None, [cfg], "/r"))
        assert sorted(f["id"] for f in full["fixed"]) == ["F-i", "S-1"] and not full["unchecked"], "dicek ulang: beres"
    print("history unchecked OK")


def _parse(argv: list[str]) -> argparse.Namespace:
    """Opsi boleh di mana saja (`--app` sebelum atau sesudah alasan); `--app=x` juga dikenali."""
    p = argparse.ArgumentParser(prog="history.py", description="Status riwayat scan mobilescan dan checklist temuan.")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--cek", metavar="ID", help="tandai temuan dicek aman (wajib alasan)")
    g.add_argument("--batal-cek", metavar="ID", help="batalkan tanda dicek aman")
    g.add_argument("--selfcheck", action="store_true")
    p.add_argument("--app", help="nama app atau paket (wajib bila ID ada di beberapa app)")
    p.add_argument("kata", nargs="*", help="alasan (untuk --cek) atau nama app (untuk status)")
    a = p.parse_intermixed_args(argv)
    if a.batal_cek and a.kata:
        p.error("--batal-cek tidak memakai alasan")
    if a.app and not (a.cek or a.batal_cek):
        p.error("--app hanya untuk --cek / --batal-cek")
    return a


def main(argv: list[str]) -> int:
    a = _parse(argv)
    if a.selfcheck:
        _selfcheck()
        return 0
    if a.cek or a.batal_cek:
        try:
            print(mark(a.cek or a.batal_cek, " ".join(a.kata) if a.cek else None, a.app))
        except (ValueError, OSError) as err:
            print(f"gagal: {err}", file=sys.stderr)
            return 1
        return 0
    print("\n".join(status_lines(" ".join(a.kata) or None)))
    return 0


if __name__ == "__main__":
    utf8_console()
    sys.exit(main(sys.argv[1:]))
