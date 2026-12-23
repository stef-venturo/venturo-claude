"""Fakta dari APK: manifest/sertifikat (androguard) + string mentah kode Dart (libapp.so).
Tidak menilai apa pun; penilaian ada di rules.py."""
from __future__ import annotations

import base64
import json
import os
import re
import string
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import cross_platform
import gitleaks_run
from findings import host_only, looks_random, safe_scheme, safe_version

try:  # androguard 4.x membanjiri log via loguru — bungkam
    from loguru import logger
    logger.remove()
except Exception:
    pass


# ---------- fakta dari APK (androguard = mesin) ----------

def _component_summary(comp, tag: str, name: str, ga) -> str:
    """Ringkasan komponen untuk laporan, disusun dari atribut yang dikenal, BUKAN XML mentah:
    komentar, <meta-data android:value>, dan path data bisa berisi secret. Host deeplink = publik."""
    head = f'<{tag} android:name="{name}" android:exported="{ga(comp, "exported")}"'
    if ga(comp, "permission"):
        head += f' android:permission="{ga(comp, "permission")}"'
    lines = [head + ">"]
    for f in comp.findall("intent-filter"):
        lines.append("  <intent-filter>")
        lines += [f'    <action android:name="{ga(a, "name")}"/>' for a in f.findall("action")]
        lines += [f'    <category android:name="{ga(c, "name")}"/>' for c in f.findall("category")]
        lines += [f'    <data android:scheme="{safe_scheme(ga(d, "scheme"))}" android:host="{ga(d, "host") or ""}"/>'
                  for d in f.findall("data") if ga(d, "scheme")]
        lines.append("  </intent-filter>")
    # nama meta-data = pengenal (mis. android.appwidget.provider, dipakai aturan widget); nilainya tidak
    lines += [f'  <meta-data android:name="{ga(m, "name")}"/> (nilainya tidak ditampilkan)'
              for m in comp.findall("meta-data")]
    return "\n".join(lines + [f"</{tag}>"])


def parse_components(app, NS: str) -> dict:
    """Dari elemen <application> lxml → komponen ter-ekspor (eksplisit + IMPLISIT),
    permission-guard, provider, deeplink. Fungsi murni → dapat diuji tanpa APK."""
    COMP_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")

    def ga(el, name):
        return el.get(NS + name) if el is not None else None

    exported, exported_xml, exported_guard, providers, deeplinks = [], {}, {}, [], []
    for comp in (app if app is not None else []):
        tag = comp.tag if isinstance(comp.tag, str) else ""
        if tag not in COMP_TAGS:
            continue
        name = ga(comp, "name") or ""
        exp = ga(comp, "exported")              # "true"/"false"/None(absen)
        perm = ga(comp, "permission")
        ifs = comp.findall("intent-filter")
        is_launcher = any(
            any(ga(ac, "name") == "android.intent.action.MAIN" for ac in f.findall("action"))
            and any(ga(c, "name") == "android.intent.category.LAUNCHER" for c in f.findall("category"))
            for f in ifs)
        for f in ifs:  # deeplink
            acts = {ga(ac, "name") for ac in f.findall("action")}
            cats = {ga(c, "name") for c in f.findall("category")}
            if "android.intent.action.VIEW" not in acts or "android.intent.category.BROWSABLE" not in cats:
                continue
            autoverify = ga(f, "autoVerify") == "true"
            for d in f.findall("data"):
                sch = ga(d, "scheme")
                if not sch:
                    continue
                dl = {"scheme": safe_scheme(sch), "host": ga(d, "host") or "", "autoverify": autoverify}
                if dl not in deeplinks:
                    deeplinks.append(dl)
        ref = bool(exp) and exp.startswith("@")   # exported="@bool/..." → resolusi runtime, tak pasti
        is_exp = (exp == "true") or ref or (exp is None and len(ifs) > 0)  # eksplisit / ref / implisit
        if is_exp and not is_launcher:
            exported.append(name)
            exported_xml[name] = _component_summary(comp, tag, name, ga)
            exported_guard[name] = {"permission": perm, "implicit": (exp is None) or ref, "tag": tag, "ref": ref}
            if tag == "provider":
                providers.append({"name": name, "grant": ga(comp, "grantUriPermissions") == "true",
                                  "permission": perm})
    return {"exported": sorted(set(exported)), "exported_xml": exported_xml,
            "exported_guard": exported_guard, "providers": providers, "deeplinks": deeplinks}


def nsc_facts(nsc_xml: str) -> dict:
    """network_security_config (teks XML, dari APK atau source) -> fakta. Fungsi murni."""
    nsc_xml = re.sub(r"<!--.*?-->", "", nsc_xml, flags=re.S)   # source mentah: komentar bukan konfigurasi
    low = nsc_xml.lower()
    # <debug-overrides> hanya aktif saat debuggable=true: user CA di sana bukan celah build rilis
    release_xml = re.sub(r"<debug-overrides\b.*?</debug-overrides>", "", nsc_xml, flags=re.S)
    base = re.search(r"""<base-config[^>]*cleartextTrafficPermitted\s*=\s*["'](true|false)["']""", nsc_xml)
    return {"found": True,
            "trust_user_ca": bool(re.search(r"""<certificates[^>]*src\s*=\s*["']user["']""", release_xml)),
            "base_cleartext": base.group(1) if base else None,   # None = ikut default targetSdk
            "cleartext_permitted": bool(re.search(r"""cleartexttrafficpermitted\s*=\s*["']true["']""", low)),
            "cleartext_domains": _nsc_cleartext_domains(nsc_xml),
            "pinning": "<pin-set" in low or "<pin " in low,
            "raw": _nsc_summary(release_xml, low)}


def _nsc_summary(release_xml: str, low: str) -> str:
    """Ringkasan NSC untuk laporan dari pola yang dikenal, BUKAN XML mentah (isi pin/teks lain tak keluar).
    Nama domain dianggap publik."""
    lines = []
    for m in re.finditer(r"<(base-config|domain-config)([^>]*)>", release_xml):
        ct = re.search(r"""cleartextTrafficPermitted\s*=\s*["'](true|false)["']""", m.group(2))
        attr = ' cleartextTrafficPermitted="%s"' % ct.group(1) if ct else ""
        lines.append(f"<{m.group(1)}{attr}>")
    lines += [f"  <domain>{d}</domain>" for d in re.findall(r"<domain[^>]*>\s*([A-Za-z0-9.*-]+)\s*</domain>", release_xml)]
    lines += [f'  <certificates src="{s}"/>' for s in re.findall(r"""<certificates[^>]*src\s*=\s*["'](\w+)["']""", release_xml)]
    if "<pin-set" in low or "<pin " in low:
        lines.append(f"  <pin-set> ({low.count('<pin ')} pin, nilainya tidak ditampilkan)")
    return "\n".join(lines)


def _nsc_files(a, ref: str) -> list[str]:
    """File res yang ditunjuk android:networkSecurityConfig (`@7F100004`, tetap jalan untuk nama
    resource yang diobfuscate). Gagal resolve -> semua res/*.xml, cara lama (lebih baik daripada buta)."""
    try:
        files = [f for _, f in a.get_android_resources().get_resolved_res_configs(int(ref.lstrip("@"), 16))]
        if files:
            return files
    except Exception:
        pass
    return [f for f in a.get_files() if f.startswith("res/") and f.endswith(".xml")]


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
RES_KEYS = ("google_api_key", "firebase_database_url", "gcm_defaultSenderId", "google_app_id")


def _app_attr(app, name: str) -> str | None:
    """Atribut android:<name> di <application>: nilai eksplisit, atau None bila atribut absen."""
    return app.get(ANDROID_NS + name) if app is not None else None


def _pkg_strings(res, pkg: str):
    """(key, nilai) RES_KEYS yang terisi di satu paket resources. Lazy: error di tengah tetap
    menyisakan key yang sudah terbaca sebelumnya."""
    for key in RES_KEYS:
        val = res.get_string(pkg, key)
        if val:
            yield key, val


def _resource_keys(a) -> tuple[list[str], str | None]:
    """Nama key Google/Firebase di resources.arsc + URL Realtime Database (URL bukan rahasia)."""
    res_keys, firebase_url = [], None
    try:
        res = a.get_android_resources()
        for pkg in res.get_packages_names():
            for key, val in _pkg_strings(res, pkg):
                res_keys.append(key)
                if key == "firebase_database_url":  # URL bukan rahasia -> boleh tampil
                    # host saja: URL bisa membawa ?auth=<token> / userinfo
                    firebase_url = host_only(val[-1] if isinstance(val, (list, tuple)) else val)
    except Exception:   # resources.arsc tak terbaca: key dianggap tak ada, aturan lain tetap jalan
        pass
    return res_keys, firebase_url


def _active_nsc(a, nsc_ref: str | None) -> dict:
    """network_security_config yang aktif. Hanya file yang ditunjuk android:networkSecurityConfig
    yang dipakai; tanpa atribut itu Android tak memakai NSC sama sekali (file NSC library diabaikan)."""
    nsc = {"found": False, "trust_user_ca": False, "cleartext_permitted": False, "pinning": False, "raw": ""}
    try:
        from androguard.core.axml import AXMLPrinter
        candidates = _nsc_files(a, nsc_ref) if nsc_ref else []
        for fn in candidates:
            try:
                nsc_xml = AXMLPrinter(a.get_file(fn)).get_xml().decode("utf-8", "ignore")
            except Exception:
                continue
            if "network-security-config" not in nsc_xml:
                continue
            nsc = nsc_facts(nsc_xml)
            break
    except Exception:   # resources/NSC tak terbaca: dianggap tanpa NSC, aturan lain tetap jalan
        pass
    return nsc


def apk_facts(apk_path: str) -> dict:
    from androguard.core.apk import APK
    a = APK(apk_path)
    mani = a.get_android_manifest_xml()      # <manifest> lxml (parsing STRUKTURAL, bukan regex)
    app = mani.find("application") if mani is not None else None
    res_keys, firebase_url = _resource_keys(a)
    comps = parse_components(app, ANDROID_NS)
    # flags dari <application> (nilai eksplisit atau None bila atribut absen)
    cleartext_attr = _app_attr(app, "usesCleartextTraffic")
    allow_backup_attr = _app_attr(app, "allowBackup")
    return {
        "package": a.get_package(),
        "app_label": _safe(a.get_app_name),                # nama yang tampil di HP (judul laporan)
        "version_name": safe_version(_safe(a.get_androidversion_name)),
        "min_sdk": int(a.get_min_sdk_version() or 0),
        "target_sdk": int(a.get_target_sdk_version() or 0),
        "permissions": sorted(a.get_permissions()),
        "exported": comps["exported"],
        "exported_xml": comps["exported_xml"],
        "exported_guard": comps["exported_guard"],         # {name: {permission, implicit, tag}}
        "providers": comps["providers"],                   # provider ter-ekspor
        "firebase_url": firebase_url,
        "cleartext": cleartext_attr == "true",
        "cleartext_attr": cleartext_attr,                  # "true"/"false"/None(absen)
        "debuggable": _app_attr(app, "debuggable") == "true",
        "allow_backup": allow_backup_attr == "true",
        "allow_backup_attr": allow_backup_attr,            # "true"/"false"/None(absen)
        "sig_v1": bool(a.is_signed_v1()),
        "sig_v2": bool(a.is_signed_v2()),
        "sig_v3": bool(a.is_signed_v3()),
        # CN penanda tangan (v1/v2/v3); None = sertifikat tak terbaca -> aturan debug-key diam, bukan "aman"
        "signer_cns": _safe(lambda: sorted({c.subject.native.get("common_name") or "" for c in a.get_certificates()})),
        "res_keys": res_keys,
        "nsc": _active_nsc(a, _app_attr(app, "networkSecurityConfig")),
        "deeplinks": comps["deeplinks"],
        "is_flutter": any("libflutter.so" in n for n in a.get_files()),
        "cross_platform": cross_platform.detect(a.get_files()),
        "libapp_too_large": _libapp_too_large(apk_path),
        "android_plugins": android_plugins(a.get_all_dex()),
        "security_libs": detect_security_libs(
            {n.rsplit("/", 1)[-1] for n in a.get_files() if n.endswith(".so")}),
    }


def _grep(txt: str, pattern: str, limit: int = 10) -> list[str]:
    """Bukti dari string libapp.so: HANYA teks yang cocok pola (mis. `setUser`) + jumlahnya, bukan baris
    utuh. Baris utuh bisa memuat token (mis. DSN Sentry `https://TOKEN@...`) yang lalu tampil di laporan."""
    hits: dict[str, int] = {}
    for m in re.finditer(pattern, txt):
        hits[m.group(0)] = hits.get(m.group(0), 0) + 1
    return [f"{k} ({n}x)" for k, n in sorted(hits.items())][:limit]


# domain library/dokumentasi/infra yang BUKAN backend app (buang dari daftar host).
_HOST_BLOCK = ("flutter.dev", "dart.dev", "github", "gstatic", "pub.dev", "pub.dartlang",
               "sentry.io", "mozilla", "googleapis", "schemas.android", "android.com",
               "w3.org", "json.org", "apache.org", "socket.io", "unpkg", "jsdelivr",
               "cloudflare", "jquery", "kotlinlang", "jetbrains", "example.com", "example.org",
               "localhost", "127.0.0.1", "google.com", "gradle.org", "openssl", "zlib",
               "ietf.org", "rfc-editor", "w3schools", "developer.android", "ngrok", "ibm.com")

# RASP / anti-tamper (proteksi runtime). Sinyal spesifik & jarang muncul selain utk deteksi,
# jadi FP rendah. Postur baik (positif); juga penanda uji dinamis oleh tim security bakal terhalang.
# freeRASP/Talsec (lib populer Flutter), RootBeer (root), anti-frida/xposed/magisk.
_RASP_RX = (r"freeRASP|freerasp|[Tt]alsec|aheaditec|RootBeer|rootbeer|isJailBroken|jailbroken"
            r"|frida-server|gum-js-loop|re\.frida|LIBFRIDA|detectFrida|XposedBridge|MagiskHide|magisk")

# Lib keamanan native yang hidup di .so TERPISAH (bukan di snapshot Dart libapp.so), jadi
# luput kalau cuma string-mine libapp.so. Dikenali lewat basename file .so (distinctif).
# cls="resilience" → sinyal RASP/anti-tamper; cls="storage" → DB terenkripsi. Tabel ekstensibel.
_SEC_LIBS = (
    ("libts.so",          "Talsec freeRASP",            "resilience"),
    ("libtoolChecker.so", "RootBeer (deteksi root)",    "resilience"),
    ("libsqlcipher.so",   "SQLCipher (DB terenkripsi)", "storage"),
)


# GeneratedPluginRegistrant (dibuat Flutter) menulis literal "Error registering plugin <nama>, <kelas>"
# per plugin Android. Literal string selamat dari R8 -> daftar plugin yang BENAR-BENAR punya
# implementasi Android (plugin khusus desktop/web tidak ikut).
_PLUGIN_REG_RX = re.compile(rb"Error registering plugin ([A-Za-z0-9_]+), ")
WEBVIEW_PLUGINS = frozenset({"webview_flutter", "webview_flutter_android",
                             "flutter_inappwebview", "flutter_inappwebview_android"})


def android_plugins(dex_blobs) -> list[str] | None:
    """Nama plugin Flutter berimplementasi Android dari DEX. None = registrant tak ditemukan
    (tak bisa dipastikan), beda dari [] yang tak mungkin terjadi bila registrant ada."""
    names = {m.decode() for blob in dex_blobs for m in _PLUGIN_REG_RX.findall(blob)}
    return sorted(names) or None


def detect_security_libs(so_names: set[str]) -> list[dict]:
    """Cocokkan basename .so dgn tabel lib keamanan. Deterministik, tanpa RE."""
    return [{"so": so, "label": label, "cls": cls}
            for so, label, cls in _SEC_LIBS if so in so_names]


# Secret berketepatan-TINGGI yang bisa terkubur di snapshot Dart (libapp.so). gitleaks
# melewati biner .so → pola ini luput dari scan secret biasa (mis. AWS AKIA). Hanya pola
# low-FP (prefiks khas + panjang tetap); key Google AIza ditangani terpisah (dart_api_keys).
_SECRET_RX = (
    ("AWS access key",      r"AKIA[0-9A-Z]{16}"),
    ("GitHub token",        r"ghp_[A-Za-z0-9]{36}"),
    ("GitHub fine-grained", r"github_pat_[A-Za-z0-9_]{60,}"),
    ("Slack token",         r"xox[baprs]-[A-Za-z0-9-]{10,48}"),
    ("Stripe live key",     r"sk_live_[A-Za-z0-9]{24,}"),
    ("Google OAuth secret", r"GOCSPX-[A-Za-z0-9_-]{20,}"),
)
PEM_LABEL = "Private key (PEM)"
_PEM_HEAD_RX = re.compile(r"-----BEGIN ((?:RSA |EC |OPENSSH |DSA )?)PRIVATE KEY-----")
_PEM_END_RX = re.compile(r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
PEM_WINDOW = 16384   # jarak header -> END yang dicari (RSA 4096 ~3.3 KB, 8192 ~6.5 KB, plus escape)
# blok tanpa END: teks sesudah header (base64, spasi, escape, header Proc-Type/DEK-Info), berhenti di `-----`
_PEM_BODY_RX = re.compile(r"(?:(?!-----)[A-Za-z0-9+/=\s:,\\-]){1,%d}" % PEM_WINDOW)
_PEM_B64_RUN = re.compile(r"[A-Za-z0-9+/=]+")   # potongan base64; pemisah apa pun (baris, `","`, `%0A`) dibuang
# blok TANPA END: isi key = baris base64 acak (huruf besar + kecil + angka, >= 24 karakter). Teks biasa setelah
# konstanta header (pesan berspasi, identifier tanpa angka, nama algoritma pendek) bukan isi key.
_PEM_DATA_LINE = re.compile(r"(?=[^\s]*\d)(?=[^\s]*[a-z])(?=[^\s]*[A-Z])[A-Za-z0-9+/=]{24,}")
# blok BER-END: cukup satu potongan acak (Ed25519 bungkus 16 pun lolos); kata/identifier library di antara
# konstanta BEGIN dan END (tanpa angka) bukan isi key
_PEM_DATA_PIECE = re.compile(r"(?=[^\s]*\d)(?=[^\s]*[a-z])(?=[^\s]*[A-Z])[A-Za-z0-9+/=]{16,}")
_PEM_TAIL_CHARS = frozenset(string.ascii_letters + string.digits + "+/=\\ \t\r\n")   # base64 + spasi + escape
# pemisah baris tertulis `\n` / `\\n` / `\t` / `\u000a` (string JSON / kode) -> baris baru
_PEM_ESCAPES = re.compile(r"\\+(?:[nrt]|u000[adAD])")   # escape baris tertulis -> key sama = digest sama
_PEM_HEADER_ONLY, _PEM_UNREADABLE = "<pem: header saja>", "<pem: isi tak utuh>"   # penanda digest, bukan nilai
PEM_MIN_DATA = 64   # jumlah karakter baris data minimal = isi key (satu baris PEM penuh)
SECRETS_SHOWN_PER_TYPE, SECRETS_SHOWN = 5, 10   # batas TAMPILAN saja; ID temuan memakai semua secret


def first_per_type(items: list[dict], n: int = SECRETS_SHOWN_PER_TYPE) -> list[dict]:
    """n item pertama per `type`, urutan tetap (potongan tampilan)."""
    count: dict[str, int] = {}
    out = []
    for x in items:
        count[x["type"]] = count.get(x["type"], 0) + 1
        if count[x["type"]] <= n:
            out.append(x)
    return out


def shown_secrets(secs: list[dict]) -> list[dict]:
    """Secret yang ditulis satu per satu di laporan; sisanya cukup jumlahnya."""
    return first_per_type(secs)[:SECRETS_SHOWN]


def _is_key_data(text: str) -> bool:
    """Teks tanpa pasangan BEGIN/END memuat data key (bukan teks lain yang kebetulan bersebelahan dengan konstanta
    header/END): header Proc-Type (key terenkripsi), atau potongan base64 acak berjumlah >= PEM_MIN_DATA karakter."""
    text = _PEM_ESCAPES.sub("\n", text)
    if text.lstrip().startswith("Proc-Type:"):
        return True
    return sum(len(w) for w in _PEM_B64_RUN.findall(text) if _PEM_DATA_LINE.fullmatch(w)) >= PEM_MIN_DATA


def _orphan_key_end(txt: str, paired: set[int]) -> bool:
    """END tanpa header pasangan yang didahului data key: header ditulis terpotong (`"-----BEGIN RSA " + "PRIVATE
    KEY-----..."`) atau tak dikenali. Konstanta END library (tanpa data di depannya) tidak dihitung."""
    for e in _PEM_END_RX.finditer(txt):
        if e.start() in paired:
            continue
        start, lo = e.start(), max(0, e.start() - PEM_WINDOW)
        while start > lo and txt[start - 1] in _PEM_TAIL_CHARS:   # hanya baris base64 yang menempel di depan END
            start -= 1
        if _is_key_data(txt[start:e.start()]):
            return True
    return False


def _pem_ended(txt: str, h) -> tuple[str, str, int] | None:
    """(isi, blok, posisi END) bila header `h` diikuti END sejenis dalam PEM_WINDOW sebelum header berikutnya dan
    isinya tak kosong. Isi = potongan base64 digabung, jadi bentuk penyimpanan apa pun (baris asli, `\n` tertulis,
    array `["..","MII.."]`, sambungan string, `&#10;`, `%0A`) tetap terbaca sebagai key dan ID-nya mengikuti nilainya."""
    end_tag = f"-----END {h.group(1)}PRIVATE KEY-----"
    limit = h.end() + PEM_WINDOW + len(end_tag)
    nxt = txt.find("-----BEGIN", h.end(), limit)
    end = txt.find(end_tag, h.end(), nxt if nxt >= 0 else limit)
    if end < 0:
        return None
    pieces = _PEM_B64_RUN.findall(_PEM_ESCAPES.sub("\n", txt[h.end():end]))
    if not any(_PEM_DATA_PIECE.fullmatch(p) for p in pieces):
        return None
    return "".join(pieces), txt[h.start():end + len(end_tag)], end


def _pem_unreadable(match: str) -> dict:
    """Entri key PEM tak utuh: digest penanda tetap (bukan nilai), temuan tak boleh ditandai dicek aman."""
    return {"type": PEM_LABEL, "match": match, "unreadable": True, "digest": gitleaks_run.value_digest(_PEM_UNREADABLE)}


def _pem_secrets(txt: str) -> list[dict]:
    """Key PEM dari ISI blok sampai -----END-----: header sama untuk semua key, jadi tak membedakan key.
    Spasi dan `\\n` tertulis dibuang dulu (key sama, format beda = satu key). Header tanpa isi (konstanta
    library) = satu entri header_only, boleh dicek aman. Blok ber-END dengan isi apa pun = key utuh (ID ikut
    isinya, jadi tanda dicek aman tak bisa menutupi key lain). Ada data key tapi tanpa END (terpotong di biner)
    = unreadable: ID tak bisa mengikuti nilainya, jadi tak boleh ditandai dicek aman. Keduanya memakai digest
    penanda tetap: begitu keadaan ini muncul (atau key utuh bertambah), ID temuan berubah dan tanda dicek
    aman lama tidak menutupinya."""
    paired: set[int] = set()
    entries = [_pem_entry(txt, h, paired) for h in _PEM_HEAD_RX.finditer(txt)]
    if _orphan_key_end(txt, paired):
        entries.append(_pem_unreadable(""))
    keep: dict[str, dict] = {}
    for e in entries:   # satu entri per digest: key sama sekali, tak utuh / header saja (digest tetap) sekali
        keep.setdefault(e["digest"], e)
    state = lambda e: 2 if e.get("header_only") else 1 if e.get("unreadable") else 0
    return sorted(keep.values(), key=lambda e: (state(e), e["digest"]))


def _pem_entry(txt: str, h, paired: set[int]) -> dict:
    """Satu header PEM -> entri key utuh / tak utuh / header saja. Posisi END yang dipakai dicatat di `paired`."""
    block = _pem_ended(txt, h)
    if block:
        paired.add(block[2])
        return {"type": PEM_LABEL, "match": block[1], "digest": gitleaks_run.value_digest(block[0])}
    body = _PEM_BODY_RX.match(txt, h.end())
    if _is_key_data(body.group(0) if body else ""):
        return _pem_unreadable(h.group(0))
    return {"type": PEM_LABEL, "match": h.group(0), "header_only": True, "digest": gitleaks_run.value_digest(_PEM_HEADER_ONLY)}


def scan_embedded_secrets(txt: str) -> list[dict]:
    """Cari pola secret low-FP di teks (string libapp.so / DEX). Semua yang cocok ikut (digest = ID temuan);
    pemanggil memotong hanya untuk tampilan (shown_secrets)."""
    out: list[dict] = []
    for label, rx in _SECRET_RX:
        out += [{"type": label, "match": m, "digest": gitleaks_run.value_digest(m)} for m in sorted(set(re.findall(rx, txt)))]
    return out + _pem_secrets(txt)


def legacy_secret_contents(secs: list[dict], pem_heads: set[str], keys: list[dict], aiza_digests: list[str]) -> dict:
    """`content` temuan menurut rumus sebelum FEI-158 (PEM = hash header, hanya 5 per jenis / 10 total ikut).
    Hanya untuk memetakan ID lama di riwayat ke ID baru (history.record): temuan yang sama tak tercatat
    beres + baru. Tanda dicek aman tidak ikut pindah.
    ponytail: hapus setelah semua riwayat lokal sudah di-scan ulang dengan versi ini."""
    old = [s["digest"] for s in first_per_type([s for s in secs if s["type"] != PEM_LABEL])]
    old += [gitleaks_run.value_digest(h) for h in sorted(pem_heads)][:SECRETS_SHOWN_PER_TYPE]
    old_keys = first_per_type(keys)
    return {"embedded": gitleaks_run.values_content(old[:SECRETS_SHOWN]),
            "dart_keys": gitleaks_run.values_content(aiza_digests[:MAX_DART_KEYS]),
            **{f"backend_{kind}": gitleaks_run.values_content(k["digest"] for k in old_keys if k["kind"] == kind)
               for kind in ("secret", "public", "token")}}


LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _nsc_cleartext_domains(nsc_xml: str) -> list[str] | None:
    """Domain yang diizinkan cleartext oleh NSC. None = berlaku global (base-config) atau XML
    tak terbaca (anggap terburuk). Dipakai membedakan izin HTTP ke localhost saja (trafik
    tak keluar HP) dari izin ke server sungguhan."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(nsc_xml)
    except ET.ParseError:
        return None
    if (root.find("base-config") is not None
            and root.find("base-config").get("cleartextTrafficPermitted") == "true"):
        return None
    return sorted({(d.text or "").strip().lower()
                   for dc in root.iter("domain-config") if dc.get("cleartextTrafficPermitted") == "true"
                   for d in dc.findall("domain")})


# Key backend (Supabase/JWT). Beda dgn _SECRET_RX: sebagian memang PUBLIK by design
# (anon / publishable, aman di klien selama RLS aktif), jadi dipisah per jenis supaya
# tidak jadi alarm palsu high. Nilai TIDAK disimpan, hanya versi tersamar.
# SDK supabase_flutter memuat literal prefiks "sb_secret_" tanpa isi -> wajib ada ekor.
_SB_KEY_RX = re.compile(r"sb_(publishable|secret)_[A-Za-z0-9_-]{20,}")
_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}")


def _mask(s: str) -> str:
    # hanya awalan (jenis key / header JWT) + panjang; ekor nilai tak pernah ditampilkan
    return f"(nilai disembunyikan, {len(s)} karakter)"


def _jwt_role(token: str) -> str | None:
    """Klaim 'role' dari payload JWT (tanpa verifikasi tanda tangan; cuma klasifikasi)."""
    try:
        seg = token.split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (ValueError, IndexError):
        return None
    role = payload.get("role") if isinstance(payload, dict) else None
    return role if isinstance(role, str) else None


def scan_backend_keys(txt: str) -> list[dict]:
    """Key Supabase format baru + JWT tertanam, diklasifikasi:
    secret (sb_secret_, JWT role=service_role) / public (sb_publishable_, JWT role=anon) /
    token (JWT lain: peran tak dikenal, perlu dicek manusia). Semua key ikut (digest = ID temuan); tampilan
    dipotong pemanggil (first_per_type)."""
    out: list[dict] = []
    for m in sorted({m.group(0) for m in _SB_KEY_RX.finditer(txt)}):
        kind = "secret" if m.startswith("sb_secret_") else "public"
        out.append({"type": "Supabase key", "kind": kind, "role": None, "masked": _mask(m),
                    "digest": gitleaks_run.value_digest(m)})
    for m in sorted(set(_JWT_RX.findall(txt))):
        role = _jwt_role(m)
        kind = {"service_role": "secret", "anon": "public"}.get(role or "", "token")
        out.append({"type": "JWT", "kind": kind, "role": role, "masked": _mask(m),
                    "digest": gitleaks_run.value_digest(m)})
    return out


# Host contoh/placeholder (xxx.supabase.co, your-server.com) ikut ke build dari teks contoh atau
# nilai default. Bukan server app -> jangan dilaporkan sebagai backend. Sengaja ketat: hanya
# label yang isinya huruf x semua (>= 3) atau diawali "your".
_PLACEHOLDER_LABEL = re.compile(r"^(?:x{3,}|your(?:[-_].*|project.*|server.*|domain.*|app.*))$", re.I)


def _is_placeholder_host(host: str) -> bool:
    return any(_PLACEHOLDER_LABEL.match(lbl) for lbl in host.split("."))


_TLD = r"(?:id|app|com|io|net|co|org|dev|xyz|co\.id|or\.id|cloud|site|tech|info|biz|pro|my\.id)"

# domain namespace/skema XML & dokumentasi yg sering tertanam di data library (ICU, XML,
# parser) -> BUKAN backend app. Dipakai menyaring cleartext_urls. TIDAK memuat localhost/
# 127.0.0.1: endpoint lokal/lab tetap dilaporkan apa adanya.
_DOC_BLOCK = ("w3.org", "ibm.com", "purl.org", "xml.org", "xmlpull.org", "oasis-open.org",
              "apache.org", "json.org", "mozilla", "schemas.android", "android.com",
              "slf4j.org", "example.com", "example.org", "w3schools")
MAX_HOSTS, MAX_ENDPOINTS = 20, 40   # potongan daftar host / path API di fakta
MAX_LISTED = 10                     # potongan daftar URL http, bucket, dan key prefs
MAX_DART_KEYS, MAX_RASP_SIGNALS = 5, 8
HTTP_PREFIX = "http://"


def _facts_from_text(txt: str) -> dict:
    """Ekstraksi fakta berbasis-TEKS dari string mentah libapp.so (lihat mine_strings).
    Version-proof: tak bergantung versi Dart, tanpa decompile."""
    return {**_network_facts(txt), **_crypto_facts(txt), **_secret_facts(txt), **_behavior_facts(txt),
            **_rasp_webview_facts(txt), **_raw_lines(txt)}


def _network_facts(txt: str) -> dict:
    """Host backend, path API, nama paket Dart terbaca, dan URL http polos."""
    # ekstrak HOST saja (tanpa path), lalu buang domain library/dokumentasi (FP di laporan)
    host_rx = re.compile(rf"https?://([A-Za-z0-9][A-Za-z0-9.-]*\.{_TLD})(?![A-Za-z])", re.I)
    hosts = sorted({h.lower() for h in host_rx.findall(txt)
                    if "." in h and not any(b in h.lower() for b in _HOST_BLOCK)
                    and not _is_placeholder_host(h.lower())})
    # path API — baik berdiri sendiri ("/api/..") maupun di dalam URL penuh
    # ("http://host/api/.."). Sebelumnya hanya yang berdiri sendiri → URL penuh luput.
    ep_rx = re.compile(r'(?:https?://[A-Za-z0-9.:_-]+)?(/(?:v[0-9]|login|api|auth|user|oauth)[A-Za-z0-9/_{}.-]*)', re.I)
    endpoints = sorted(set(ep_rx.findall(txt)))
    # jumlah path 'package:xxx/yyy.dart' yang KEBACA → indikator obfuscation:
    # app TAK di-obfuscate menyisakan banyak nama paket utuh; --obfuscate mengacaknya habis.
    readable_dart_pkgs = len(set(re.findall(r'package:[a-z0-9_]+/[a-z0-9_/]+\.dart', txt)))
    return {
        "hosts": hosts[:MAX_HOSTS],
        "endpoints": endpoints[:MAX_ENDPOINTS],   # dipakai di dalam (sensitivitas), tak pernah ditampilkan
        "endpoint_count": len(endpoints),          # jumlah sebenarnya (daftar di atas dipotong MAX_ENDPOINTS)
        "readable_dart_pkgs": readable_dart_pkgs,
        # URL http polos (cleartext) tertanam, termasuk localhost (statis tak bisa memastikan
        # server benar melayani cleartext → temuan ditandai needs-dynamic).
        # host tanpa titik selain localhost = teks petunjuk terjemahan (http://deine-server-ip), bukan URL
        "cleartext_urls": _cleartext_urls(txt),
    }


def _is_backend_http_url(u: str) -> bool:
    host = u[len(HTTP_PREFIX):]
    return (not any(b in u.lower() for b in _DOC_BLOCK)
            and not _is_placeholder_host(host.split(":")[0].lower())
            and ("." in host or host.split(":")[0] == "localhost"))


def _cleartext_urls(txt: str) -> list[str]:
    # URL yang diikuti '@' = bagian userinfo (user:password@host), bukan host: diganti host setelah '@'.
    # Userinfo berhenti di / ? #: '@' di query/fragment (`?email=a@b.co`) bukan userinfo, host tetap yang depan.
    found = [m.group(0) for m in re.finditer(r'http://[A-Za-z0-9.\-]+(?::\d{2,5})?(?![\w.-])(?![^\s/?#"\'@]*@)', txt)]
    found += [f"http://{h}" for h in re.findall(r'http://[^\s/?#@"\']+@([A-Za-z0-9.\-]+)', txt)]
    return sorted({u for u in found if _is_backend_http_url(u)})[:MAX_LISTED]


def _crypto_facts(txt: str) -> dict:
    """Nama cipher flutter_secure_storage dan transformasi crypto Java/Dart."""
    return {
        # Token ber-garis-bawah = NAMA ENUM cipher flutter_secure_storage (Android), BUKAN kode
        # crypto app. v9 default CBC + RSA PKCS1; v10+ default GCM + OAEP. Nama enum yang tak
        # dipakai ikut terbuang tree-shaking, jadi CBC tanpa GCM = app memakai default v9.
        "aes_gcm": "AES_GCM_NoPadding" in txt,
        "aes_cbc": "AES_CBC_PKCS7Padding" in txt,
        "rsa_pkcs1": "RSA_ECB_PKCS1Padding" in txt,
        "rsa_pkcs1_java": "RSA/ECB/PKCS1" in txt,   # bentuk transformasi Java: crypto app sungguhan
        "hmac": bool(re.search(r"Hmac|HMAC", txt)),
    }


def _secret_facts(txt: str) -> dict:
    """Bucket Firebase, key Google, secret berketepatan tinggi, dan key Supabase/JWT di biner."""
    secs, pem_heads = scan_embedded_secrets(txt), {h.group(0) for h in _PEM_HEAD_RX.finditer(txt)}
    keys = scan_backend_keys(txt)
    return {
        # bucket Firebase Storage (tanpa skema http:// → luput dari host_rx) & key Google
        # yang terkubur di snapshot Dart (gitleaks sering lewat di .so biner)
        "fb_buckets": sorted({b.lower() for b in re.findall(
            r'[a-z0-9][a-z0-9.-]*\.(?:firebasestorage\.app|appspot\.com)', txt, re.I)})[:MAX_LISTED],
        # semua key ikut ID temuan; tampilan dipotong MAX_DART_KEYS di aturan
        "dart_api_keys": (aiza := sorted(set(re.findall(r'AIza[A-Za-z0-9_-]{35}', txt)))),
        "dart_api_key_digests": (aiza_d := [gitleaks_run.value_digest(k) for k in aiza]),
        "embedded_secrets": secs,                         # AWS/GitHub/Stripe/PEM di biner (gitleaks lewati .so)
        "backend_keys": keys,                             # Supabase sb_*/JWT, diklasifikasi secret/public/token
        "legacy_contents": legacy_secret_contents(secs, pem_heads, keys, aiza_d),
    }


def _behavior_facts(txt: str) -> dict:
    """Sentry, lokasi, pinning, penyimpanan aman, dan key SharedPreferences bernama sensitif."""
    return {
        "sentry_setuser": "setUser" in txt and "Sentry" in txt,
        "sentry_disabled": bool(re.search(r"Sentry disabled|SENTRY_DSN[^\n]*(?:tidak|not|kosong|empty)", txt, re.I)),
        "loc_stream": _loc_stream(txt),
        "loc_oneshot": "getCurrentPosition" in txt,
        # P2: TLS pinning level-Dart (dio/http/plugin) — memperbaiki false-negative "tak ada pinning"
        "tls_pinning": bool(re.search(
            r"CertificatePinning|certificate_pinning|ssl_pinning|SslPinning"
            r"|pinned[A-Za-z]*[Cc]ertificate|http_certificate_pinning", txt)),
        # setTrustedCertificatesBytes SENDIRIAN bukan bukti pinning: dipakai juga utk MENAMBAH
        # CA ke trust store default (FluffyChat: root Let's Encrypt utk Android lama). Pinning
        # asli butuh SecurityContext(withTrustedRoots: false) -> argumen bool, tak terlihat di string.
        "custom_trust": "setTrustedCertificatesBytes" in txt,
        "secure_storage": bool(re.search(r"FlutterSecureStorage|flutter_secure_storage", txt)),
        # SharedPreferences dipakai + ADA key bernama sensitif (token/password/…) →
        # indikasi data sensitif disimpan plaintext (bukan di secure storage).
        # Key = lowercase snake_case di dalam quote → hindari FP dari label UI.
        "shared_prefs": bool(re.search(r"SharedPreferences(?!<)", txt)),
        # hanya KATA sensitifnya (password/token/...), bukan teks key: teks itu bisa saja nilai, bukan nama
        "sensitive_pref_keys": sorted({m.group(1) for m in re.finditer(
            r'"[a-z0-9_]*(token|password|passwd|secret|api_?key|credential|jwt|refresh|session)[a-z0-9_]*"', txt)}),  # TANPA re.I: key storage = snake_case
    }


def _rasp_webview_facts(txt: str) -> dict:
    """Sinyal RASP/anti-tamper dan WebView."""
    return {
        # RASP/anti-tamper runtime (freeRASP/Talsec/RootBeer/anti-frida)
        "rasp": bool(re.search(_RASP_RX, txt)),
        "rasp_signals": sorted({m.lower() for m in re.findall(_RASP_RX, txt)})[:MAX_RASP_SIGNALS],
        "raw_rasp": _grep(txt, _RASP_RX),
        "webview": bool(re.search(r"webview_flutter|InAppWebView|WebViewController|android\.webkit\.WebView", txt)),
        "webview_js": bool(re.search(r"JavascriptMode\.unrestricted|setJavaScriptEnabled|addJavascriptChannel|javaScriptEnabled", txt)),
    }


def _raw_lines(txt: str) -> dict:
    """Baris mentah string libapp.so sebagai bukti yang bisa ditelusuri."""
    return {
        # baris mentah string libapp.so (bukti yang bisa ditelusuri)
        "raw_crypto": _grep(txt, r"AES_(?:GCM|CBC)|RSA_ECB_(?:PKCS1Padding|OAEPPadding|OAEPwithSHA_\d+andMGF1Padding)|Hmac|HMAC|PKCS7"),
        "raw_sentry": _grep(txt, r"setUser|beforeSend|Sentry"),
        "raw_loc": _grep(txt, r"getPositionStream|Timer\.periodic|WorkManager|getCurrentPosition"),
        "raw_pinning": _grep(txt, r"CertificatePinning|certificate_pinning|ssl_pinning|SslPinning|setTrustedCertificates|pinned[A-Za-z]*[Cc]ert"),
        "raw_webview": _grep(txt, r"[Ww]ebview|WebView|Javascript|javaScript"),
    }


def _ascii_strings(data: bytes, minlen: int = 6) -> str:
    """Implementasi 'strings' sederhana (tanpa dependensi biner). Ambil deret ASCII
    cetak ber-panjang >= minlen. Deterministik, tanpa dependensi biner."""
    out, buf = [], bytearray()
    for b in data:
        if 32 <= b < 127:
            buf.append(b)
        else:
            if len(buf) >= minlen:
                out.append(buf.decode("ascii"))
            buf.clear()
    if len(buf) >= minlen:
        out.append(buf.decode("ascii"))
    return "\n".join(out)


# Batas ekstraksi APK (anti zip bomb). Ukuran asli dari header zip (zipfile berhenti di
# file_size saat membaca, jadi header yang bohong tak bisa melewatinya). Data 11 Des: APK
# terbesar di 12 app uji = 299 MB total, 112 MB satu file -> batas ini jauh di atas APK normal.
MAX_UNPACKED_BYTES = 2 * 1024**3
MAX_ENTRIES = 100_000
MAX_LIBAPP_BYTES = 512 * 1024**2


def _check_unpack_size(z: zipfile.ZipFile) -> None:
    infos = z.infolist()
    total = sum(i.file_size for i in infos)
    if len(infos) > MAX_ENTRIES or total > MAX_UNPACKED_BYTES:
        raise ValueError(f"APK terlalu besar untuk diekstrak ({len(infos)} file, {total // 2**20} MB; "
                         f"batas {MAX_ENTRIES} file / {MAX_UNPACKED_BYTES // 2**20} MB)")


def _safe(getter):
    """androguard melempar KeyError untuk atribut manifest yang absen (mis. versionName)."""
    try:
        return getter()
    except (KeyError, AttributeError, ValueError):
        return None


def _libapp_too_large(apk_path: str) -> bool:
    """True bila ada libapp.so melebihi MAX_LIBAPP_BYTES (analisis kode Dart dilewati), supaya
    laporan tak salah menyebutnya build debug."""
    try:
        with zipfile.ZipFile(apk_path) as z:
            return any(i.filename.endswith("/libapp.so") and i.file_size > MAX_LIBAPP_BYTES
                       for i in z.infolist())
    except (OSError, zipfile.BadZipFile):
        return False


def _read_libapp(apk_path: str) -> bytes:
    """Byte libapp.so dari APK (pilih arm64 dulu, lalu ABI apa pun)."""
    try:
        with zipfile.ZipFile(apk_path) as z:
            cands = [n for n in z.namelist() if n.endswith("/libapp.so") and "/lib/" in "/" + n]
            ordered = [n for pref in ("arm64-v8a", "x86_64", "armeabi-v7a") for n in cands if pref in n] + cands
            for n in ordered[:1]:
                if z.getinfo(n).file_size > MAX_LIBAPP_BYTES:
                    print(f"  (libapp.so {z.getinfo(n).file_size // 2**20} MB melebihi batas "
                          f"{MAX_LIBAPP_BYTES // 2**20} MB, analisis string Dart dilewati)", file=sys.stderr)
                    return b""
                return z.read(n)
    except (OSError, zipfile.BadZipFile, KeyError):
        pass
    return b""


def mine_strings(apk_path: str) -> dict:
    """Fakta kode Dart dari string mentah libapp.so. Deterministik dan version-proof (jalan di
    Dart versi apa pun). Batas: tanpa decompile, jadi app yang di-obfuscate hanya bisa ditandai
    "kemungkinan", dan konteks pemanggil (mis. siapa memakai AES-CBC) tak terlihat."""
    data = _read_libapp(apk_path)
    if not data:
        return {}
    facts = _facts_from_text(_ascii_strings(data))
    facts["re_source"] = "strings"
    return facts


class GitleaksSkipped(Exception):
    """Scan secret APK tidak selesai. Pemanggil WAJIB menandai status ran=False (bukan "0 secret")."""


def run_gitleaks(apk_path: str, gitleaks_bin: str) -> list[dict]:
    try:
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(apk_path) as z:
                _check_unpack_size(z)
                z.extractall(d)
            Path(d, gitleaks_run.IGNORE_FILE).unlink(missing_ok=True)   # isi APK tak boleh membungkam gitleaks
            try:   # gitleaks_run: nilai secret tak pernah keluar dari proses gitleaks (hash di dalam gitleaks)
                found = gitleaks_run.run(gitleaks_bin, ["detect", "--source", d, "--no-git"], timeout=180)
            except gitleaks_run.Unavailable as e:
                raise GitleaksSkipped(str(e)) from None
            except subprocess.CalledProcessError as e:
                raise GitleaksSkipped(f"gitleaks gagal (exit {e.returncode})") from None
            except (OSError, ValueError) as e:
                raise GitleaksSkipped(f"laporan gitleaks tak terbaca ({type(e).__name__})") from e
            # path di dalam APK (assets/flutter_assets/.env), bukan folder sementara acak:
            # dev/.env dan prod/.env tetap dua temuan, dan lokasi sama di setiap scan
            return [{**s, "File": os.path.relpath(s.get("File") or "", d)} for s in found]
    except ValueError as e:   # dari _check_unpack_size
        raise GitleaksSkipped(str(e)) from e
    except subprocess.TimeoutExpired as e:
        raise GitleaksSkipped("gitleaks melewati batas waktu 180 dtk") from e
    except (OSError, zipfile.BadZipFile) as e:
        raise GitleaksSkipped(f"APK tak bisa diekstrak ({type(e).__name__})") from e


_LOC_STREAM_RX = r"getPositionStream|onLocationChanged|requestLocationUpdates"


def _loc_stream(txt: str) -> bool:
    """Pelacakan lokasi kontinu: hanya dari API stream lokasi yang langsung.
    Dulu "API lokasi + Timer.periodic/WorkManager" juga dihitung, tapi teksnya satu binary
    utuh: timer milik fitur lain (OTP, debounce) ikut terhitung → alarm palsu di app yang
    cuma ambil lokasi sekali (getCurrentPosition). Polling via timer kini tak terdeteksi;
    ponytail: butuh konteks pemanggil (decompile Dart) untuk mendeteksinya dengan benar."""
    return bool(re.search(_LOC_STREAM_RX, txt))
