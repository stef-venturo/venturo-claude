"""Gabungkan hasil scan APK + scan source jadi satu laporan. Deterministik: kunci cocok tetap,
urutan tetap, tanpa tebakan. Hasilnya JSON terstruktur yang bisa diolah Claude lebih lanjut.

Aturan gabung:
- Temuan konfigurasi yang ada di APK dan source (aturan sama) jadi SATU item `origin: keduanya`.
  Kunci: kategori + lokasi aturan (nama komponen dicocokkan juga bila ditulis relatif `.Nama`).
  Severity diambil dari APK (yang benar-benar dirilis); bila source beda, dicatat `source_severity`.
- Temuan yang hanya di salah satu: `origin: apk` / `origin: source`.
- Secret repo + library = `origin: source` (nilai secret tidak pernah ada di data ini).
- Placeholder `${...}` / SDK tak terbaca di source dijawab dari APK bila APK membawa nilainya.
- Skor = skor APK saja (yang menyentuh user adalah yang dirilis).
"""
from __future__ import annotations

from history import assign_ids, stable_id, unique_id

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
ORIGIN_ORDER = {"keduanya": 0, "apk": 1, "source": 2}
FIX_SHIPPED = ("Cabut dan rotasi secret ini di layanannya sekarang, lalu hapus dari kode. Nilainya sudah ikut "
               "APK yang pernah dirilis, jadi siapa pun bisa mengambilnya.")
FIX_REPO = ("Rotasi secret ini di layanannya, lalu hapus dari repo. Menghapus saja tidak cukup: riwayat git "
            "tetap menyimpannya untuk semua yang punya akses repo.")
MANIFEST = "android/app/src/main/AndroidManifest.xml"
# temuan APK yang berasal dari atribut placeholder di source: (kategori, awalan lokasi aturan APK)
PLACEHOLDER_RULES = {"android:usesCleartextTraffic": ("MSTG-NETWORK-2", "AndroidManifest"),
                     "android:allowBackup": ("MSTG-STORAGE-8", "AndroidManifest"),
                     "android:networkSecurityConfig": (None, "network_security_config")}
MANIFEST_FLAGS = {"android:usesCleartextTraffic": "usesCleartextTraffic", "android:allowBackup": "allowBackup",
                  "android:networkSecurityConfig": "networkSecurityConfig"}


def _secret_key(s: dict) -> tuple:
    return s.get("RuleID"), s.get("File"), s.get("SecretHash") or s.get("StartLine")


def _secret_groups(rep: dict) -> dict[tuple, dict]:
    """(jenis, file, nilai) -> temuan terparah + ada di file sekarang + commit yang memuatnya."""
    groups: dict[tuple, dict] = {}
    for where, items in (("now", rep.get("working_tree") or []), ("history", rep.get("history") or [])):
        for s in items:
            g = groups.setdefault(_secret_key(s), {"s": s, "now": False, "commits": set()})
            g["now"] = g["now"] or where == "now"
            if SEV_ORDER[s["severity"]] < SEV_ORDER[g["s"]["severity"]]:
                g["s"] = s   # commit beda bisa beda nasib (mis. satu pernah masuk lib/): pakai yang terparah
            if where == "history" and s.get("Commit"):
                g["commits"].add(s["Commit"][:7])
    return groups


COMMITS_SHOWN = 5   # SHA commit yang disebut di bukti; sisanya cukup jumlahnya


def _secret_evidence(s: dict, g: dict) -> str:
    where = "ada di file sekarang" if g["now"] else "sudah dihapus dari file, masih di riwayat git"
    if s.get("gitignored"):
        where = "ada di file yang di-gitignore (tidak ter-commit, tapi tetap ikut dibundel)"
    elif g.get("outside_now"):
        where = "masih ada di file ini, yang sekarang di luar folder app"
    if g["commits"]:
        where += f"; tercatat di {len(g['commits'])} commit ({', '.join(sorted(g['commits'])[:COMMITS_SHOWN])})"
    if s.get("app_paths"):
        where += (f"; file di path ini pernah di-rename ke {s['app_paths'][-1]} (folder app), jadi secret ini "
                  "bisa pernah ikut app: tetap dihitung temuan app")
    elif s.get("app_path"):
        where += f"; file ini kemudian dipindah ke {s['app_path']}"
    if s.get("former_path"):
        where += f"; pernah ada di {s['former_path']}, yang ikut APK saat app masih di folder lamanya"
    if s.get("renames_unread"):
        where += ("; perpindahan file tak terbaca dari riwayat git, jadi tidak bisa dipastikan di luar folder app: "
                  "tetap dihitung")
    elif s.get("scope_uncertain"):
        where += ("; path ini sudah tidak ada di repo, jadi tidak bisa dipastikan di luar folder app "
                  "(app mungkin pernah di folder lain): tetap dihitung")
    return where + ("; IKUT ke APK" if s["ships_in_apk"] else "; tidak ikut APK")


def _secret_item(rule: str, path: str, g: dict) -> dict:
    s = g["s"]
    return {
        "id": None, "severity": s["severity"], "confidence": "suspected", "category": "MSTG-STORAGE-1",
        "cwe": "CWE-798", "source": "gitleaks", "kind": "secret",
        "title": f"Kemungkinan secret ({rule})",
        "location": f"{path}:{s.get('StartLine')}", "in_working_tree": g["now"], "commits": sorted(g["commits"]),
        "ships_in_apk": s["ships_in_apk"],
        "evidence": _secret_evidence(s, g),
        "remediation": FIX_SHIPPED if s["ships_in_apk"] else FIX_REPO,
        "cvss": {**s["cvss"], "band": s["severity"]},
        "secret_hash": s.get("SecretHash"),
    }


def secret_items(rep: dict) -> list[dict]:
    """Temuan secret file sekarang + riwayat git digabung per (jenis, file, nilai secret).
    Nilai = hash bergaram dari gitleaks_run: secret yang sama di banyak commit = satu temuan."""
    groups = _secret_groups(rep)
    for s in (rep.get("outside_app") or {}).get("working_tree") or []:   # nilai + file sama, kini di luar app
        if g := groups.get(_secret_key(s)):
            g["outside_now"] = not g["now"]
    out = [_secret_item(rule, path, g) for (rule, path, _), g in sorted(groups.items(), key=lambda kv: (
        SEV_ORDER.get(kv[1]["s"]["severity"], 9), kv[0][1] or "", kv[1]["s"].get("StartLine") or 0))]
    # ID tanpa nomor baris (baris bergeser != beres), dengan hash nilai: tanda tak pindah ke secret lain
    assign_ids(out, "S", lambda x: (x["category"], x["location"], x["title"], x.get("secret_hash")))
    for x in out:
        x.pop("secret_hash", None)
    return out


def _library_basis(f: dict) -> str:
    basis = "Skor resmi advisory (" + f["cvss"]["version"].replace("_", " ") + ")."
    return f"{basis} {f['scope_note']}" if f.get("scope_note") else basis


def library_items(lib: dict) -> list[dict]:
    """Temuan OSV -> kartu laporan. Lokasi = file tempat versi ditulis (pubspec.lock / build.gradle / catalog)."""
    taken: set[str] = set()
    return [{
        "id": unique_id(stable_id("L", "MSTG-CODE-5", f["package"], f["id"]), taken), "severity": f["severity"], "confidence": "confirmed", "category": "MSTG-CODE-5",
        "source": "osv", "kind": "library", "package": f["package"], "version": f["version"], "fixed": f["fixed"],
        "title": f"{f['package']} {f['version']}: {f['summary'] or f['id']}"
                 + (f" ({f['scope_label']})" if f.get("scope") in ("dev", "build") else ""),
        "location": f.get("location") or lib.get("location") or "pubspec.lock", "evidence": f"{f['id']} ({f['url']})",
        "remediation": ("Naikkan ke versi " + " / ".join(f["fixed"])) if f["fixed"] else "Belum ada versi perbaikan; cari pengganti paket.",
        **({"cvss": {"score": f["cvss"]["score"], "vector": f["cvss"]["vector"],
                     "band": f["severity"], "basis": _library_basis(f)}} if f.get("cvss") else {}),
    } for f in lib.get("findings") or []]


def _place_rank(apk_loc: str, src_loc: str, app_id: str | None) -> int | None:
    """Kecocokan lokasi aturan: 0 = persis / `.Pay` = `<applicationId>.Pay`, 1 = hanya sufiks
    (namespace beda dari applicationId), None = tidak cocok. Rank rendah dipakai lebih dulu supaya
    komponen plugin `io.plugin.Pay` tidak merebut pasangan `com.x.Pay`."""
    if apk_loc == src_loc or (src_loc.startswith(".") and app_id and apk_loc == app_id + src_loc):
        return 0
    return 1 if src_loc.startswith(".") and apk_loc.endswith(src_loc) else None


def _match_config(apk_items: list[dict], src_items: list[dict], app_id: str | None = None) -> list[dict]:
    used, out = set(), []
    for s in src_items:
        src_loc = s.get("rule_location") or ""
        ranked = sorted((r, i) for i, a in enumerate(apk_items) if i not in used and a["category"] == s["category"]
                        for r in [_place_rank(a["location"], src_loc, app_id)] if r is not None)
        hit = ranked[0][1] if ranked else None
        if hit is None:
            out.append({**s, "origin": "source", "fix_in": s["location"]})
            continue
        used.add(hit)
        a = apk_items[hit]
        out.append({**a, "origin": "keduanya", "fix_in": s["location"],
                    **({"source_severity": s["severity"]} if s["severity"] != a["severity"] else {})})
    out += [{**a, "origin": "apk", "fix_in": None} for i, a in enumerate(apk_items) if i not in used]
    return out


def _resolve_uncertain(uncertain: list[dict], apk_target: dict) -> list[dict]:
    """Jawab nilai `tak pasti` di source dari APK yang dirilis (bila APK membawa nilainya)."""
    mani = apk_target.get("manifest") or {}
    out = []
    for u in uncertain:
        if u["what"] in MANIFEST_FLAGS:
            val = mani.get(MANIFEST_FLAGS[u["what"]], "?")
            answer = ("ada (file NSC terpasang)" if val is True else "tidak ada") if isinstance(val, bool) else (
                "absen (default platform)" if val is None else val)
        elif u.get("kind") == "variant_manifest":   # manifest APK = hasil gabung varian yang di-build
            answer = "lihat temuan APK (manifest hasil gabung varian yang dirilis)"
        elif u["what"] in ("minSdk", "targetSdk"):
            answer = apk_target.get("min_sdk" if u["what"] == "minSdk" else "target_sdk")
        else:
            answer = None
        out.append({**u, "apk_value": answer})
    return out


def _link_placeholders(merged: list[dict], uncertain: list[dict], manifest: str = MANIFEST) -> None:
    """Temuan APK saja yang nilainya datang dari placeholder `${...}` di source: tunjuk tempat memperbaikinya."""
    for u in uncertain:
        rule = PLACEHOLDER_RULES.get(u["what"])
        if not rule:
            continue
        cat, loc_prefix = rule
        for x in merged:
            if x["origin"] == "apk" and x["location"].startswith(loc_prefix) and cat in (None, x["category"]):
                x["fix_in"] = f"{manifest} ({u['what']}={u['value']}, nilainya diisi manifestPlaceholders di gradle)"


def _is_secret(x: dict) -> bool:
    """Rumus M-ID sebelum 0.8.2: hanya secret gitleaks (repo / isi APK) yang memuat ID asal."""
    return x.get("kind") == "secret" or (x.get("source") == "gitleaks" and x.get("cwe") == "CWE-798")


def _follows_value(x: dict) -> bool:
    """ID asal ikut nilai: secret gitleaks + key/secret yang tertanam di biner APK (Findings.add_with_legacy)."""
    return _is_secret(x) or bool(x.get("id_by_value"))


def _merged_key(follows_value):
    return lambda x: (x["category"], x["location"], x["title"], x["id"] if follows_value(x) else None)


def _collect(apk_rep: dict, src_rep: dict, cfg: dict) -> list:
    """Temuan APK (dicocokkan ke config source) + secret + library dari source."""
    apk_items = [x for x in apk_rep.get("findings", []) if not x.get("positive")]
    merged = _match_config(apk_items, cfg.get("findings") or [], cfg.get("application_id"))
    merged += [{**x, "origin": "source", "fix_in": x["location"]} for x in secret_items(src_rep)]
    merged += [{**x, "origin": "source", "fix_in": x["location"]} for x in library_items(src_rep.get("libraries") or {})]
    return merged


def _point_signing_to_gradle(merged: list, cfg: dict) -> None:
    gradle = (cfg.get("sdk") or {}).get("gradle")
    for x in merged:   # kunci penanda tangan diatur di signingConfigs gradle
        if gradle and (x.get("cvss") or {}).get("id") == "DEBUG_SIGNED":
            x["fix_in"] = f"{gradle} (signingConfigs.release)"


def _assign_merged_ids(merged: list) -> None:
    # ID tetap antar scan: kunci sama dengan pencocokan (kategori + lokasi + judul). Di laporan gabungan
    # `id` = M-ID (yang dicatat riwayat dan dipakai --cek); ID asal APK/source disimpan di `origin_id`.
    # Secret: ID asal (sudah memuat hash nilai) ikut kunci, supaya tanda dicek aman di M-ID juga menempel
    # ke nilai secret, bukan ke file/judul (rotasi atau hapus satu secret tak memindahkan tanda).
    assign_ids(merged, "M", _merged_key(_follows_value), field="mid")
    # M-ID menurut rumus lama: riwayat gabungan dipetakan ke ID baru (history.record), bukan beres + baru.
    # Menimpa legacy_id milik ID asal (F-...), yang tak pernah tercatat di riwayat gabungan.
    assign_ids(merged, "M", _merged_key(_is_secret), field="legacy_id")
    for x in merged:
        if x["legacy_id"] == x["mid"]:
            del x["legacy_id"]
        x["origin_id"], x["id"] = x.get("id"), x["mid"]


def _merged_items(apk_rep: dict, src_rep: dict, cfg: dict) -> tuple[list, list]:
    """(temuan gabungan berurutan dengan ID M, hal tak pasti dari config)."""
    merged = _collect(apk_rep, src_rep, cfg)
    uncertain = _resolve_uncertain(cfg.get("uncertain") or [], apk_rep.get("target") or {})
    _link_placeholders(merged, uncertain, cfg.get("manifest") or MANIFEST)
    _point_signing_to_gradle(merged, cfg)
    merged.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), ORIGIN_ORDER[x["origin"]], x["title"], x["location"]))
    _assign_merged_ids(merged)
    return merged, uncertain


def _merge_summary(apk_rep: dict, merged: list) -> dict:
    apk_sum = apk_rep.get("summary") or {}
    reason = {"unscored_reason": apk_sum["unscored_reason"]} if apk_sum.get("unscored_reason") else {}
    return {"score": apk_sum.get("score"), **reason,
            "counts": {s: sum(1 for x in merged if x["severity"] == s) for s in SEV_ORDER},
            "by_origin": {o: sum(1 for x in merged if x["origin"] == o) for o in ORIGIN_ORDER}}


MAX_SUFFIXES = 3   # dua dimensi flavor + build type


def package_match(app_id: str | None, suffixes: list[str], pkg: str | None,
                  alt_ids: list[str] | None = None) -> bool | None:
    """Paket APK = applicationId repo (atau override per flavor) + applicationIdSuffix flavor dan/atau build type,
    masing-masing paling banyak sekali."""
    if not app_id or not pkg:
        return None
    from itertools import permutations
    ends = {"".join(p) for n in range(MAX_SUFFIXES + 1) for p in permutations(suffixes, n)}
    return any(pkg == base + e for base in (alt_ids or [app_id]) for e in ends)


def merge(apk_rep: dict, src_rep: dict) -> dict:
    cfg = src_rep.get("config") or {}
    merged, uncertain = _merged_items(apk_rep, src_rep, cfg)
    app_id, pkg = cfg.get("application_id"), (apk_rep.get("target") or {}).get("package")
    return {
        "tool": "mobilescan", "schema": "0.2-combined",
        "package_match": package_match(app_id, cfg.get("application_id_suffixes") or [], pkg,
                                       cfg.get("application_ids")),
        "package": pkg, "application_id": app_id,
        "summary": _merge_summary(apk_rep, merged),
        "merged": merged,
        "uncertain": uncertain,
        "good": [x for x in apk_rep.get("findings", []) if x.get("positive")],
        "apk": apk_rep, "source": src_rep,
    }


def _fixture() -> tuple[dict, dict]:
    """Contoh kecil APK + source untuk selfcheck merge dan render gabungan."""
    cv = {"id": "CLEARTEXT", "score": 7.6, "vector": "v", "band": "high"}
    apk = {"target": {"package": "com.x", "min_sdk": 24, "target_sdk": 36,
                      "manifest": {"usesCleartextTraffic": "true", "allowBackup": None, "networkSecurityConfig": True}},
           "summary": {"score": 61},
           "findings": [
               {"id": "F001", "severity": "high", "category": "MSTG-NETWORK-2", "title": "Cleartext",
                "location": "AndroidManifest (usesCleartextTraffic=true)", "cvss": cv},
               {"id": "F002", "severity": "medium", "category": "MSTG-PLATFORM-1", "title": "Exported",
                "location": "com.x.Pay"},
               {"id": "F003", "severity": "medium", "category": "MSTG-PLATFORM-1", "title": "Exported",
                "location": "io.plugin.Receiver"},
               {"id": "F004", "severity": "info", "category": "MSTG-CODE-2", "title": "Baik", "location": "m",
                "positive": True}]}
    src = {"config": {"application_id": "com.x", "findings": [
               {"severity": "high", "category": "MSTG-NETWORK-2", "title": "Cleartext",
                "location": "android/app/src/main/AndroidManifest.xml",
                "rule_location": "AndroidManifest (usesCleartextTraffic=true)"},
               {"severity": "medium", "category": "MSTG-PLATFORM-1", "title": "Exported",
                "location": "android/app/src/main/AndroidManifest.xml (.Pay)", "rule_location": ".Pay"},
               {"severity": "low", "category": "MSTG-RESILIENCE-1", "title": "minSdk 23",
                "location": "android/app/build.gradle", "rule_location": "AndroidManifest"}],
               "uncertain": [{"what": "android:allowBackup", "value": "${allowBackup}", "why": "w"},
                             {"what": "minSdk", "value": "a ? 24 : 23", "why": "w"}]},
           "working_tree": [{"RuleID": "aws-access-token", "File": "lib/k.dart", "StartLine": 3, "ships_in_apk": True,
                             "severity": "critical", "cvss": {"id": "EMBEDDED_SECRET", "score": 9.3, "vector": "v", "basis": "b"}}],
           "history": [], "libraries": {"findings": []}}
    return apk, src


def _selfcheck() -> None:
    apk, src = _fixture()
    m = merge(apk, src)
    got = [(x["severity"], x["origin"], x["fix_in"]) for x in m["merged"]]
    assert got == [("critical", "source", "lib/k.dart:3"),
                   ("high", "keduanya", "android/app/src/main/AndroidManifest.xml"),
                   ("medium", "keduanya", "android/app/src/main/AndroidManifest.xml (.Pay)"),
                   ("medium", "apk", None),
                   ("low", "source", "android/app/build.gradle")], got
    assert m["merged"][3]["location"] == "io.plugin.Receiver", "komponen plugin hanya di APK"
    assert m["package_match"] is True and m["summary"]["score"] == 61, "skor = skor APK"
    assert [u["apk_value"] for u in m["uncertain"]] == ["absen (default platform)", 24], m["uncertain"]
    assert len(m["good"]) == 1 and not any(x.get("positive") for x in m["merged"]), "positif dipisah"
    assert merge(apk, src) == m, "deterministik: input sama -> output sama"
    plug = {"id": "F000", "severity": "medium", "category": "MSTG-PLATFORM-1", "title": "Exported",
            "location": "io.plugin.Pay"}
    mp = merge({**apk, "findings": [plug] + apk["findings"]}, src)
    assert [x["location"] for x in mp["merged"] if x["origin"] == "keduanya" and x["title"] == "Exported"] == ["com.x.Pay"], \
        "komponen app harus menang atas komponen plugin bernama sama"
    assert merge({**apk, "target": {**apk["target"], "package": "com.y"}}, src)["package_match"] is False
    _selfcheck_ids(apk, src, m)
    _selfcheck_fix_in(apk, src)
    _selfcheck_secret_ids()
    _selfcheck_package_match()
    print("merge selfcheck OK")


def _selfcheck_ids(apk: dict, src: dict, m: dict) -> None:
    """M-ID unik dan tetap (temuan baru tak menggeser ID lain); `id` = M-ID, ID asal tetap ada."""
    mids = [x["mid"] for x in m["merged"]]
    assert len(set(mids)) == len(mids) and all(i.startswith("M-") for i in mids), mids
    extra = {"id": "F011", "severity": "high", "category": "MSTG-CODE-9", "title": "Baru", "location": "x"}
    assert set(mids) <= {x["mid"] for x in merge({**apk, "findings": [extra] + apk["findings"]}, src)["merged"]}, \
        "ID tetap: temuan baru tidak menggeser ID temuan lain"
    # laporan gabungan: `id` = M-ID (yang dicatat riwayat), ID asal tetap ada
    assert all(x["id"] == x["mid"] for x in m["merged"]), "id gabungan harus sama dengan yang dicatat riwayat"
    assert {x["origin_id"] for x in m["merged"] if x["origin"] == "apk"} <= {f["id"] for f in apk["findings"]}


def _selfcheck_fix_in(apk: dict, src: dict) -> None:
    """Tempat memperbaiki temuan APK saja: placeholder manifest (modul Flutter / native) dan signing gradle."""
    bk = {"id": "F009", "severity": "medium", "category": "MSTG-STORAGE-8", "title": "Backup", "location": "AndroidManifest"}
    with_bk = {**apk, "findings": apk["findings"] + [bk]}
    note = "(android:allowBackup=${allowBackup}, nilainya diisi manifestPlaceholders di gradle)"
    m2 = merge(with_bk, src)
    assert [x["fix_in"] for x in m2["merged"] if x["title"] == "Backup"] == [f"{MANIFEST} {note}"]
    native_manifest = "mobile/src/main/AndroidManifest.xml"
    variant = {"what": "mobile/src/prod/AndroidManifest.xml", "value": "manifest varian", "why": "w",
               "kind": "variant_manifest"}
    nat_src = {**src, "config": {**src["config"], "manifest": native_manifest,
                                 "uncertain": src["config"]["uncertain"] + [variant]}}
    mn = merge(with_bk, nat_src)
    assert [x["fix_in"] for x in mn["merged"] if x["title"] == "Backup"] == [f"{native_manifest} {note}"], \
        "repo native: perbaikan placeholder di manifest modul app"
    assert mn["uncertain"][-1]["apk_value"].startswith("lihat temuan APK"), "manifest varian dijawab manifest APK"
    dbg = {"id": "F010", "severity": "high", "category": "MSTG-CODE-1", "title": "Debug", "location": "META-INF",
           "cvss": {"id": "DEBUG_SIGNED"}}
    m3 = merge({**apk, "findings": apk["findings"] + [dbg]},
               {**src, "config": {**src["config"], "sdk": {"gradle": "android/app/build.gradle"}}})
    assert [x["fix_in"] for x in m3["merged"] if x["title"] == "Debug"] == ["android/app/build.gradle (signingConfigs.release)"]


def _selfcheck_package_match() -> None:
    """Paket APK = applicationId + suffix flavor dan/atau build type (FEI-143)."""
    sfx = [".staging", ".debug"]
    for pkg in ("com.x", "com.x.debug", "com.x.staging.debug"):
        assert package_match("com.x", sfx, pkg), pkg
    for pkg in ("com.x.prod", "com.xy"):
        assert package_match("com.x", sfx, pkg) is False, pkg
    assert package_match("com.x", [], "com.x.debug") is False and package_match(None, sfx, "com.x") is None
    three = [".free", ".eu", ".debug"]
    assert package_match("com.x", three, "com.x.free.eu.debug"), "dua dimensi flavor + build type"
    assert package_match("com.x", sfx, "com.y.pro.debug", ["com.x", "com.y.pro"]), "applicationId override flavor"


def _selfcheck_secret_ids() -> None:
    """Review PR #27: tanda dicek aman menempel ke NILAI secret (hash gitleaks_run), bukan ke baris."""
    def sec(line: int, h: str | None = None, commit: str | None = None) -> dict:
        return {"RuleID": "generic-api-key", "File": "lib/k.dart", "StartLine": line, "severity": "medium",
                "ships_in_apk": True, "cvss": {"score": 5.3, "vector": "v", "basis": "b"},
                **({"SecretHash": h} if h else {}), **({"Commit": commit} if commit else {})}

    def ids(*pairs: tuple[int, str]) -> list[str]:
        return [x["id"] for x in secret_items({"working_tree": [sec(n, h) for n, h in pairs]})]
    fake = ids((5, "f" * 12))[0]
    assert ids((9, "f" * 12)) == [fake], "satu secret, barisnya bergeser: ID sama (bukan beres + baru)"
    both = ids((3, "a" * 12), (5, "f" * 12))
    assert fake in both and len(set(both)) == 2, "key asli ditambah di atas: key palsu tetap ID-nya, key asli ID baru"
    assert ids((5, "a" * 12)) == [both[0]] != [fake], "key palsu dihapus: key asli tak mewarisi ID key palsu"
    assert ids((5, "c" * 12)) != [fake], "nilai dirotasi dengan nama sama: ID baru, tanda tak ikut"
    assert ids((5, "f" * 12), (3, "a" * 12)) == both, "urutan gitleaks tak mengubah ID"
    one = secret_items({"working_tree": [sec(5, "f" * 12)], "history": [sec(2, "f" * 12, "abc1234def")]})
    assert len(one) == 1 and one[0]["commits"] == ["abc1234"], "nilai sama di riwayat git = satu temuan"
    assert all("secret_hash" not in x and "SecretHash" not in x for x in one), "hash tak ikut ke item laporan"
    gone = secret_items({"history": [sec(5, "f" * 12, "abc1234def")]})
    assert gone[0]["id"] == ids((5, "f" * 12))[0], "tinggal di riwayat git: ID tetap"

    def mids(*pairs: tuple[int, str]) -> list[str]:   # mode gabungan: M-ID juga ikut nilai secret
        m = merge({"findings": []}, {"working_tree": [sec(n, h) for n, h in pairs]})
        return [x["id"] for x in m["merged"]]
    m_fake = mids((5, "f" * 12))[0]
    assert mids((9, "f" * 12)) == [m_fake], "gabungan: baris geser, M-ID sama"
    assert mids((5, "c" * 12)) != [m_fake], "gabungan: nilai dirotasi -> M-ID baru"
    two = mids((3, "a" * 12), (5, "f" * 12))
    assert m_fake in two and len(set(two)) == 2 and not any(i.endswith("-2") for i in two), two
    assert mids((5, "a" * 12)) != [m_fake], "gabungan: key ditandai dihapus, sisanya tak mewarisi M-ID"


if __name__ == "__main__":
    _selfcheck()
