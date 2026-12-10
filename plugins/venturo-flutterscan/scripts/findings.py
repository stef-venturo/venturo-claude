"""Struktur temuan + skor (sumber tunggal angka skor). Dipakai rules.py & flutterscan.py."""
from __future__ import annotations

SEV_PENALTY = {"high": 15, "medium": 8, "low": 3, "info": 0}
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

    def add(self, source, severity, confidence, category, title, location, evidence,
            remediation, cwe=None, tags=None, **extra) -> None:
        f = {
            "id": f"F{len(self.items) + 1:03d}",
            "source": source, "severity": severity, "confidence": confidence,
            "category": category, "title": title, "location": location,
            "evidence": evidence, "remediation": remediation,
        }
        if cwe:
            f["cwe"] = cwe
        if tags:
            f["tags"] = tags
        f.update(extra)
        self.items.append(f)


HIGH_FLOOR = 70      # HIGH confirmed/needs-dynamic → tak boleh di atas ini
HIGH_SOFT_CAP = 85   # HIGH apa pun (termasuk suspected) → tak boleh "kelihatan aman"


def compute_score(items: list[dict], in_scope: bool) -> int | None:
    """Skor dari daftar temuan + keyakinannya (sumber tunggal angka skor)."""
    if not in_scope:
        return None  # app native di luar cakupan — hanya permukaan, DEX tak dibaca
    penalties = sum(SEV_PENALTY[x["severity"]] * CONF_FACTOR.get(x.get("confidence"), 1.0)
                    for x in items if not x.get("positive"))
    score = max(0, round(100 - penalties))
    highs = [x for x in items if x["severity"] == "high" and not x.get("positive")]
    if highs:
        score = min(score, HIGH_SOFT_CAP)   # ada HIGH apa pun → tak boleh "kelihatan aman"
        if any(x.get("confidence") in ("confirmed", "needs-dynamic") for x in highs):
            # Floor: HIGH confirmed ATAU needs-dynamic berpaparan fatal (mis. Firebase rules
            # terbuka) → tak boleh diloloskan sebelum dicek. `suspected` cukup di soft-cap 85.
            score = min(score, HIGH_FLOOR)
    return score
