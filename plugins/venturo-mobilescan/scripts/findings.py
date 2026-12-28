"""Struktur temuan + skor (sumber tunggal angka skor). Dipakai rules.py & mobilescan.py."""
from __future__ import annotations

from urllib.parse import urlsplit

from cvss_map import rate
from history import stable_id, unique_id
from ios.common import HIDDEN, looks_random, safe_scheme, safe_version  # noqa: F401  (satu sumber penyaring teks)


def host_only(url: str) -> str:
    """URL dari file yang dipindai -> skema + host saja (userinfo, path, query bisa berisi token)."""
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return ""
    return f"{u.scheme}://{u.hostname}" if u.scheme and u.hostname else ""

SEV_PENALTY = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
# penalti ditimbang keyakinan: temuan tak-terkonfirmasi tak dihukum penuh
CONF_FACTOR = {"confirmed": 1.0, "suspected": 0.5, "needs-dynamic": 0.35}
DANGEROUS = {
    "android.permission.CAMERA": "kamera (foto/video)",
    "android.permission.ACCESS_FINE_LOCATION": "lokasi presisi (GPS)",
    "android.permission.ACCESS_COARSE_LOCATION": "lokasi perkiraan",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "lokasi di background",
    "android.permission.WRITE_EXTERNAL_STORAGE": "tulis penyimpanan bersama",
    "android.permission.READ_EXTERNAL_STORAGE": "baca penyimpanan bersama",
    "android.permission.RECORD_AUDIO": "rekam audio",
    "android.permission.READ_CONTACTS": "baca kontak",
    "android.permission.READ_PHONE_STATE": "status telepon",
}


class Findings:
    def __init__(self) -> None:
        self.items: list[dict] = []
        self._ids: set[str] = set()

    def add(self, source, severity, confidence, category, title, location, evidence,
            remediation, cwe=None, tags=None, cvss=None, content=None, **extra) -> None:
        f = {
            # ID tetap antar scan (aturan + lokasi), bukan nomor urut: hasil scan bisa dibandingkan.
            # content: hash nilai secret (dari gitleaks_run), supaya tanda dicek aman menempel ke nilainya
            "id": unique_id(stable_id("F", category, location, title, content), self._ids),
            "source": source, "severity": severity, "confidence": confidence,
            "category": category, "title": title, "location": location,
            "evidence": evidence, "remediation": remediation,
        }
        if cwe:
            f["cwe"] = cwe
        if tags:
            f["tags"] = tags
        if cvss:
            f["cvss"] = _cvss_for(cvss, severity)
        f.update(extra)
        self.items.append(f)

    def add_with_legacy(self, *args, legacy_content=None, **kw) -> None:
        """add() untuk temuan yang ID-nya ikut nilai secret. legacy_content = content menurut rumus ID lama
        (facts.legacy_secret_contents); bila beda, ID lamanya dicatat (legacy_id) supaya riwayat memetakannya
        ke ID baru (history.record), bukan beres + baru."""
        self.add(*args, **kw)
        f = self.items[-1]
        if kw.get("content"):   # laporan gabungan memuat ID ini di M-ID (merge._assign_merged_ids)
            f["id_by_value"] = True
        if legacy_content and legacy_content != kw.get("content"):
            f["legacy_id"] = stable_id("F", f["category"], f["location"], f["title"], legacy_content)


def _cvss_for(rule_id: str, severity: str) -> dict:
    """Lampirkan vektor CVSS. Severity wajib sama dengan pita skornya (kecuali aturan bersyarat,
    yang severity-nya tetap medium dan skornya jadi peringatan). Beda = bug aturan -> gagal keras."""
    r = rate(rule_id)
    expected = "medium" if r["conditional"] else r["band"]
    if severity != expected:
        raise ValueError(f"severity {severity} tak cocok CVSS {r['score']} ({r['band']}) untuk {rule_id}")
    return dict(r)   # salinan: dict hasil rate() di-cache, jangan sampai termutasi lewat satu temuan


MAX_SCORE = 100
CRITICAL_SOFT_CAP = 60  # CRITICAL apa pun (termasuk suspected) -> di bawah app yang "cuma" punya HIGH confirmed (maks 70)
CRITICAL_FLOOR = 50     # CRITICAL confirmed/needs-dynamic -> tak boleh di atas ini
HIGH_FLOOR = 70      # HIGH confirmed/needs-dynamic → tak boleh di atas ini
HIGH_SOFT_CAP = 85   # HIGH apa pun (termasuk suspected) → tak boleh "kelihatan aman"


def _cap(score: int, active: list[dict], severity: str, soft_cap: int, floor: int) -> int:
    """Batas skor bila ada temuan `severity`: soft_cap untuk apa pun, floor bila confirmed/needs-dynamic."""
    hits = [x for x in active if x["severity"] == severity]
    if not hits:
        return score
    score = min(score, soft_cap)
    if any(x.get("confidence") in ("confirmed", "needs-dynamic") for x in hits):
        score = min(score, floor)
    return score


def compute_score(items: list[dict], in_scope: bool) -> int | None:
    """Skor dari daftar temuan + keyakinannya (sumber tunggal angka skor)."""
    if not in_scope:
        return None  # Target di luar cakupan penilaian tidak diberi skor.
    active = [x for x in items if not x.get("positive")]
    penalties = sum(SEV_PENALTY[x["severity"]] * CONF_FACTOR.get(x.get("confidence"), 1.0) for x in active)
    score = max(0, round(MAX_SCORE - penalties))
    # CRITICAL apa pun -> maks 60, confirmed/needs-dynamic -> maks 50.
    score = _cap(score, active, "critical", CRITICAL_SOFT_CAP, CRITICAL_FLOOR)
    # HIGH apa pun -> tak boleh "kelihatan aman" (85); HIGH confirmed ATAU needs-dynamic berpaparan
    # fatal (mis. Firebase rules terbuka) -> tak boleh diloloskan sebelum dicek (70). suspected cukup 85.
    return _cap(score, active, "high", HIGH_SOFT_CAP, HIGH_FLOOR)
