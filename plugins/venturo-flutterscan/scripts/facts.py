"""Fakta dari APK: manifest/sertifikat (androguard) + kode Dart (output Blutter atau
string mentah libapp.so). Tidak menilai apa pun; penilaian ada di rules.py."""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

try:  # androguard 4.x membanjiri log via loguru — bungkam
    from loguru import logger
    logger.remove()
except Exception:
    pass


# ---------- fakta dari APK (androguard = mesin) ----------

def parse_components(app, NS: str) -> dict:
    """Dari elemen <application> lxml → komponen ter-ekspor (eksplisit + IMPLISIT),
    permission-guard, provider, deeplink. Fungsi murni → dapat diuji tanpa APK."""
    from lxml import etree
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
                dl = {"scheme": sch, "host": ga(d, "host") or "", "autoverify": autoverify}
                if dl not in deeplinks:
                    deeplinks.append(dl)
        ref = bool(exp) and exp.startswith("@")   # exported="@bool/..." → resolusi runtime, tak pasti
        is_exp = (exp == "true") or ref or (exp is None and len(ifs) > 0)  # eksplisit / ref / implisit
        if is_exp and not is_launcher:
            exported.append(name)
            exported_xml[name] = etree.tostring(comp, pretty_print=True).decode("utf-8", "ignore").strip()
            exported_guard[name] = {"permission": perm, "implicit": (exp is None) or ref, "tag": tag, "ref": ref}
            if tag == "provider":
                providers.append({"name": name, "grant": ga(comp, "grantUriPermissions") == "true",
                                  "permission": perm})
    return {"exported": sorted(set(exported)), "exported_xml": exported_xml,
            "exported_guard": exported_guard, "providers": providers, "deeplinks": deeplinks}


def apk_facts(apk_path: str) -> dict:
    from androguard.core.apk import APK
    a = APK(apk_path)
    NS = "{http://schemas.android.com/apk/res/android}"
    mani = a.get_android_manifest_xml()      # <manifest> lxml (parsing STRUKTURAL, bukan regex)
    app = mani.find("application") if mani is not None else None

    def gattr(el, name):
        return el.get(NS + name) if el is not None else None

    # flags dari <application> (nilai eksplisit atau None bila atribut absen)
    cleartext_attr = gattr(app, "usesCleartextTraffic")
    allow_backup_attr = gattr(app, "allowBackup")
    debuggable = gattr(app, "debuggable") == "true"

    res_keys, firebase_url = [], None
    try:
        res = a.get_android_resources()
        for pkg in res.get_packages_names():
            for key in ("google_api_key", "firebase_database_url", "gcm_defaultSenderId", "google_app_id"):
                val = res.get_string(pkg, key)
                if val:
                    res_keys.append(key)
                    if key == "firebase_database_url":  # URL bukan rahasia -> boleh tampil
                        firebase_url = val[-1] if isinstance(val, (list, tuple)) else val
    except Exception:
        pass

    # network_security_config.xml (cari di res/xml apa pun namanya; AXML biner)
    nsc = {"found": False, "trust_user_ca": False, "cleartext_permitted": False, "pinning": False, "raw": ""}
    try:
        from androguard.core.axml import AXMLPrinter
        for fn in a.get_files():
            if not (fn.startswith("res/") and fn.endswith(".xml")):
                continue
            try:
                nsc_xml = AXMLPrinter(a.get_file(fn)).get_xml().decode("utf-8", "ignore")
            except Exception:
                continue
            if "network-security-config" not in nsc_xml:
                continue
            nsc["found"] = True
            low = nsc_xml.lower()
            nsc["trust_user_ca"] = bool(re.search(r'<certificates[^>]*src="user"', nsc_xml))
            nsc["cleartext_permitted"] = 'cleartexttrafficpermitted="true"' in low
            nsc["cleartext_domains"] = _nsc_cleartext_domains(nsc_xml)
            nsc["pinning"] = "<pin-set" in low or "<pin " in low
            nsc["raw"] = re.sub(r"\n\s*\n", "\n", nsc_xml).strip()
            break
    except Exception:
        pass

    comps = parse_components(app, NS)
    exported_sorted = comps["exported"]
    exported_xml = comps["exported_xml"]
    exported_guard = comps["exported_guard"]
    providers = comps["providers"]
    deeplinks = comps["deeplinks"]
    return {
        "package": a.get_package(),
        "version_name": a.get_androidversion_name(),
        "min_sdk": int(a.get_min_sdk_version() or 0),
        "target_sdk": int(a.get_target_sdk_version() or 0),
        "permissions": sorted(a.get_permissions()),
        "exported": exported_sorted,
        "exported_xml": exported_xml,
        "exported_guard": exported_guard,                  # {name: {permission, implicit, tag}}
        "providers": providers,                            # provider ter-ekspor
        "firebase_url": firebase_url,
        "cleartext": cleartext_attr == "true",
        "cleartext_attr": cleartext_attr,                  # "true"/"false"/None(absen)
        "debuggable": debuggable,
        "allow_backup": allow_backup_attr == "true",
        "allow_backup_attr": allow_backup_attr,            # "true"/"false"/None(absen)
        "sig_v1": bool(a.is_signed_v1()),
        "sig_v2": bool(a.is_signed_v2()),
        "sig_v3": bool(a.is_signed_v3()),
        "res_keys": res_keys,
        "nsc": nsc,
        "deeplinks": deeplinks,
        "is_flutter": any("libflutter.so" in n for n in a.get_files()),
        "android_plugins": android_plugins(a.get_all_dex()),
        "security_libs": detect_security_libs(
            {n.rsplit("/", 1)[-1] for n in a.get_files() if n.endswith(".so")}),
    }


def _grep(txt: str, pattern: str, limit: int = 10) -> list[str]:
    rx = re.compile(pattern)
    seen, out = set(), []
    for ln in txt.splitlines():
        s = ln.strip()
        if s and rx.search(s) and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


def detect_obfuscation(out_dir: str) -> dict:
    """Dart --obfuscate mengganti URL library jadi token acak ('// lib: , url: aAe')
    alih-alih 'package:foo/bar.dart'. Rasio URL non-paket tinggi -> terobfuscate.

    Dua jebakan yang dulu bikin salah:
      1) build NORMAL menata asm per-paket (nested) → glob non-rekursif ketemu 0 file.
      2) field `lib:` SERING kosong walau non-obf; sinyal asli ada di field `url:`.
    """
    asm = Path(out_dir) / "asm"
    files = sorted(asm.rglob("*.dart"))[:1000]  # rekursif: normal nested, obf flat
    if not files:
        return {}
    real = garb = 0
    samples = []
    url_rx = re.compile(r"// lib: .*?, url: (.*)")
    for p in files:
        try:
            with p.open("r", encoding="utf-8", errors="ignore") as fh:
                first = fh.readline()
        except OSError:
            continue
        m = url_rx.match(first)
        if not m:
            continue
        url = m.group(1).strip()
        # URL library asli: 'package:..', 'dart:..', atau path ber-'/'. Selain itu = acak.
        if url.startswith(("package:", "dart:")) or "/" in url:
            real += 1
        else:
            garb += 1
            if len(samples) < 4:
                samples.append(first.strip())
    total = real + garb
    if total == 0:
        return {}
    ratio = garb / total
    # obf nyata ~1.0, non-obf ~0.0 → ambang 0.5 memisah bersih (dulu 0.8 meleset di 0.788)
    return {"obfuscated": ratio >= 0.5, "obf_ratio": round(ratio, 3),
            "obf_total": total, "obf_samples": samples}


# domain library/dokumentasi/infra yang BUKAN backend app (buang dari daftar host).
_HOST_BLOCK = ("flutter.dev", "dart.dev", "github", "gstatic", "pub.dev", "pub.dartlang",
               "sentry.io", "mozilla", "googleapis", "schemas.android", "android.com",
               "w3.org", "json.org", "apache.org", "socket.io", "unpkg", "jsdelivr",
               "cloudflare", "jquery", "kotlinlang", "jetbrains", "example.com", "example.org",
               "localhost", "127.0.0.1", "google.com", "gradle.org", "openssl", "zlib",
               "ietf.org", "rfc-editor", "w3schools", "developer.android", "ngrok", "ibm.com")

# --- Panen endpoint dari output Blutter (lebih lengkap dari allowlist regex pp.txt) ---
# File app yang lazim memuat endpoint (heuristik NAMA FILE, general, bukan nama app).
_NET_FILE = re.compile(r"(api|client|service|repo|network|endpoint|http|dio|remote|datasource|_url|baseurl|graphql)", re.I)
# skeleton tanggal/jam intl ("/M/d", "/HH:mm") sering ketangkep sbg "path" → buang.
_DATE_SKEL = re.compile(r"^/[yMdHmsEaGQLwWkKSzZ.:_\- /]+$")
_PATH_EXT = (".dart", ".html", ".png", ".jpg", ".jpeg", ".svg", ".json", ".webp", ".css",
             ".js", ".ttf", ".otf", ".gif", ".ico", ".xml", ".yaml", ".properties")
_URL_LIT = re.compile(r'"(https?://[^"\s]+)"')
_PATH_LIT = re.compile(r'"(/[A-Za-z][A-Za-z0-9/_{}.\-]+)"')
_EP_CAP = 300  # app riset besar punya ~171; batas longgar biar app besar tak terpotong, tapi tetap berbatas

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
    ("Private key (PEM)",   r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
)


def scan_embedded_secrets(txt: str) -> list[dict]:
    """Cari pola secret low-FP di teks (string libapp.so / output Blutter)."""
    out: list[dict] = []
    for label, rx in _SECRET_RX:
        for m in sorted(set(re.findall(rx, txt)))[:5]:
            out.append({"type": label, "match": m})
    return out[:10]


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
    return s if len(s) <= 14 else f"{s[:10]}…{s[-4:]}"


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
    token (JWT lain: peran tak dikenal, perlu dicek manusia)."""
    out: list[dict] = []
    for m in sorted({m.group(0) for m in _SB_KEY_RX.finditer(txt)})[:5]:
        kind = "secret" if m.startswith("sb_secret_") else "public"
        out.append({"type": "Supabase key", "kind": kind, "role": None, "masked": _mask(m)})
    for m in sorted(set(_JWT_RX.findall(txt)))[:5]:
        role = _jwt_role(m)
        kind = {"service_role": "secret", "anon": "public"}.get(role or "", "token")
        out.append({"type": "JWT", "kind": kind, "role": role, "masked": _mask(m)})
    return out


def _clean_ep(p: str) -> str | None:
    """Saring string yang jelas BUKAN endpoint (skeleton tanggal intl, aset, path file/doc)."""
    p = p.rstrip(".,")
    if len(p) < 2 or _DATE_SKEL.match(p):
        return None
    low = p.lower()
    if any(low.endswith(e) for e in _PATH_EXT) or "/lib/" in low or ".dev/" in low or "/docs/" in low:
        return None
    return p


def _app_pkg_dirs(asm: Path) -> list[Path]:
    """Folder paket app di output Blutter = subdir asm/ (bukan SDK flutter/dart) yang memuat
    main.dart. GENERAL: tak bergantung nama app, cuma struktur entrypoint Flutter. Kosong bila
    app di-obfuscate (nama paket teracak → tak ada main.dart kebaca)."""
    try:
        return [d for d in asm.iterdir() if d.is_dir() and not d.name.startswith(".")
                and d.name not in ("flutter", "dart") and (d / "main.dart").exists()]
    except OSError:
        return []


def _harvest_endpoints(out_dir: str, txt: str) -> tuple[list[str], list[str]]:
    """Endpoint+host dari output Blutter, dua mode auto (keduanya general, nol nama app di kode):
    - SCOPED (app TAK obfuscate): paket app punya main.dart → panen literal URL/path dari file
      bernuansa network (nama file api/client/service/...). Bersih & presisi.
    - POOL (app obfuscate): tak ada paket app → jatuh ke string pool pp.txt + filter noise. Lebih
      berisik (campur nama rute), wajar utk daftar KANDIDAT; runtime yang mengkonfirmasi."""
    asm = Path(out_dir) / "asm"
    paths: set[str] = set()
    hosts: set[str] = set()
    pkgs = _app_pkg_dirs(asm) if asm.is_dir() else []
    if pkgs:  # --- SCOPED ---
        for pk in pkgs:
            for f in pk.rglob("*.dart"):
                if not _NET_FILE.search(f.name):
                    continue
                try:
                    t = f.read_text("utf-8", "ignore")
                except OSError:
                    continue
                for u in _URL_LIT.findall(t):
                    m = re.match(r'https?://([^/"\s]+)(/[^"\s]*)?', u)
                    if not m:
                        continue
                    h = m.group(1).lower()
                    if "." in h and not any(b in h for b in _HOST_BLOCK):
                        hosts.add(h)
                    if m.group(2) and (cp := _clean_ep(m.group(2))):
                        paths.add(cp)
                for r in _PATH_LIT.findall(t):
                    if cp := _clean_ep(r):
                        paths.add(cp)
    else:  # --- POOL (obfuscate): string asm sering tak ter-inline → pakai pp.txt ---
        for r in _PATH_LIT.findall(txt):
            if cp := _clean_ep(r):
                paths.add(cp)
    return sorted(paths), sorted(hosts)


def _facts_from_text(txt: str) -> dict:
    """Ekstraksi fakta berbasis-TEKS. Jalan di pp.txt (output Blutter) MAUPUN string
    mentah libapp.so (fallback tanpa RE) — regex-nya identik, jadi sinyal bertahan
    walau Blutter gagal (mis. versi Dart belum didukung). Lihat mine_blutter / mine_strings."""
    TLD = r"(?:id|app|com|io|net|co|org|dev|xyz|co\.id|or\.id|cloud|site|tech|info|biz|my\.id)"
    # ekstrak HOST saja (tanpa path), lalu buang domain library/dokumentasi (FP di laporan)
    HOST_BLOCK = _HOST_BLOCK
    # domain namespace/skema XML & dokumentasi yg sering tertanam di data library (ICU, XML,
    # parser) -> BUKAN backend app. Dipakai menyaring cleartext_urls. TIDAK memuat localhost/
    # 127.0.0.1: endpoint lokal/lab tetap dilaporkan apa adanya.
    DOC_BLOCK = ("w3.org", "ibm.com", "purl.org", "xml.org", "xmlpull.org", "oasis-open.org",
                 "apache.org", "json.org", "mozilla", "schemas.android", "android.com",
                 "slf4j.org", "example.com", "example.org", "w3schools")
    host_rx = re.compile(rf"https?://([A-Za-z0-9][A-Za-z0-9.-]*\.{TLD})(?![A-Za-z])", re.I)
    hosts = sorted({h.lower() for h in host_rx.findall(txt)
                    if "." in h and not any(b in h.lower() for b in HOST_BLOCK)})
    # path API — baik berdiri sendiri ("/api/..") maupun di dalam URL penuh
    # ("http://host/api/.."). Sebelumnya hanya yang berdiri sendiri → URL penuh luput.
    ep_rx = re.compile(r'(?:https?://[A-Za-z0-9.:_-]+)?(/(?:v[0-9]|login|api|auth|user|oauth)[A-Za-z0-9/_{}.-]*)', re.I)
    endpoints = sorted(set(ep_rx.findall(txt)))
    # jumlah path 'package:xxx/yyy.dart' yang KEBACA → indikator obfuscation tanpa Blutter:
    # app TAK di-obfuscate menyisakan banyak nama paket utuh; --obfuscate mengacaknya habis.
    readable_dart_pkgs = len(set(re.findall(r'package:[a-z0-9_]+/[a-z0-9_/]+\.dart', txt)))
    return {
        "hosts": hosts[:20],
        "endpoints": endpoints[:40],
        "readable_dart_pkgs": readable_dart_pkgs,
        # URL http polos (cleartext) tertanam, termasuk localhost (statis tak bisa memastikan
        # server benar melayani cleartext → temuan ditandai needs-dynamic).
        # host tanpa titik selain localhost = teks petunjuk terjemahan (http://deine-server-ip), bukan URL
        "cleartext_urls": sorted({u for u in re.findall(r'http://[A-Za-z0-9.\-]+(?::\d{2,5})?', txt)
                                  if not any(b in u.lower() for b in DOC_BLOCK)
                                  and ("." in u[7:] or u[7:].split(":")[0] == "localhost")})[:10],
        # Token ber-garis-bawah = NAMA ENUM cipher flutter_secure_storage (Android), BUKAN kode
        # crypto app. v9 default CBC + RSA PKCS1; v10+ default GCM + OAEP. Nama enum yang tak
        # dipakai ikut terbuang tree-shaking, jadi CBC tanpa GCM = app memakai default v9.
        "aes_gcm": "AES_GCM_NoPadding" in txt,
        "aes_cbc": "AES_CBC_PKCS7Padding" in txt,
        "rsa_pkcs1": "RSA_ECB_PKCS1Padding" in txt,
        "rsa_pkcs1_java": "RSA/ECB/PKCS1" in txt,   # bentuk transformasi Java: crypto app sungguhan
        "hmac": bool(re.search(r"Hmac|HMAC", txt)),
        # bucket Firebase Storage (tanpa skema http:// → luput dari host_rx) & key Google
        # yang terkubur di snapshot Dart (gitleaks sering lewat di .so biner)
        "fb_buckets": sorted({b.lower() for b in re.findall(
            r'[a-z0-9][a-z0-9.-]*\.(?:firebasestorage\.app|appspot\.com)', txt, re.I)})[:10],
        "dart_api_keys": sorted(set(re.findall(r'AIza[A-Za-z0-9_-]{35}', txt)))[:5],
        "embedded_secrets": scan_embedded_secrets(txt),   # AWS/GitHub/Stripe/PEM di biner (gitleaks lewati .so)
        "backend_keys": scan_backend_keys(txt),           # Supabase sb_*/JWT, diklasifikasi secret/public/token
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
        "sensitive_pref_keys": sorted(set(re.findall(
            r'"([a-z0-9_]*(?:token|password|passwd|secret|api_?key|credential|jwt|refresh|session)[a-z0-9_]*)"',
            txt)))[:10],  # TANPA re.I: key storage = snake_case; hindari FP simbol CamelCase framework
        # RASP/anti-tamper runtime (freeRASP/Talsec/RootBeer/anti-frida)
        "rasp": bool(re.search(_RASP_RX, txt)),
        "rasp_signals": sorted({m.lower() for m in re.findall(_RASP_RX, txt)})[:8],
        "raw_rasp": _grep(txt, _RASP_RX),
        "webview": bool(re.search(r"webview_flutter|InAppWebView|WebViewController|android\.webkit\.WebView", txt)),
        "webview_js": bool(re.search(r"JavascriptMode\.unrestricted|setJavaScriptEnabled|addJavascriptChannel|javaScriptEnabled", txt)),
        # baris mentah pp.txt (bukti yang bisa ditelusuri)
        "raw_crypto": _grep(txt, r"AES_(?:GCM|CBC)|RSA_ECB_\w+|Hmac|HMAC|PKCS7"),
        "raw_sentry": _grep(txt, r"setUser|beforeSend|Sentry"),
        "raw_loc": _grep(txt, r"getPositionStream|Timer\.periodic|WorkManager|getCurrentPosition"),
        "raw_pinning": _grep(txt, r"CertificatePinning|certificate_pinning|ssl_pinning|SslPinning|setTrustedCertificates|pinned[A-Za-z]*[Cc]ert"),
        "raw_webview": _grep(txt, r"[Ww]ebview|WebView|Javascript|javaScript"),
    }


def mine_blutter(out_dir: str) -> dict:
    """RE penuh via output Blutter (pp.txt). Butuh Blutter sukses (versi Dart didukung)."""
    pp = Path(out_dir) / "pp.txt"
    if not pp.exists():
        return detect_obfuscation(out_dir)  # pp hilang tapi asm bisa ada
    txt = pp.read_text("utf-8", "ignore")
    dvf = Path(out_dir) / ".dart_version"
    dart_version = dvf.read_text("utf-8", "ignore").strip() if dvf.exists() else None
    facts = {**detect_obfuscation(out_dir), "dart_version": dart_version,
             "re_source": "blutter", **_facts_from_text(txt)}
    # panen endpoint dari struktur asm (lebih lengkap dari allowlist regex pp.txt); kalau dapat,
    # pakai itu dan gabung host. Kalau kosong (output aneh), pertahankan hasil regex teks.
    eps, hosts = _harvest_endpoints(out_dir, txt)
    if eps:
        facts["endpoints"] = eps[:_EP_CAP]
        facts["hosts"] = sorted(set(facts.get("hosts", [])) | set(hosts))[:20]
    return facts


def _ascii_strings(data: bytes, minlen: int = 6) -> str:
    """Implementasi 'strings' sederhana (tanpa dependensi biner). Ambil deret ASCII
    cetak ber-panjang >= minlen. Deterministik; dipakai fallback RE tanpa Blutter."""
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
    """Fallback RE DETERMINISTIK tanpa Blutter: ambil string mentah libapp.so lalu
    jalankan regex yang SAMA seperti mine_blutter. Version-proof (jalan di Dart versi
    apa pun, termasuk yang belum didukung Blutter). Batas: tanpa decompile penuh, jadi
    obfuscation & konteks kode (caller crypto) tak tersedia; sinyal berbasis-string
    (endpoint/host/cleartext/firebase/AIza/nama-library pinning-crypto-webview) tetap hidup."""
    data = _read_libapp(apk_path)
    if not data:
        return {}
    facts = _facts_from_text(_ascii_strings(data))
    facts["re_source"] = "strings"   # penanda: RE-lite (tanpa Blutter)
    return facts


class GitleaksSkipped(Exception):
    """Scan secret APK tidak selesai. Pemanggil WAJIB menandai status ran=False (bukan "0 secret")."""


def run_gitleaks(apk_path: str, gitleaks_bin: str) -> list[dict]:
    try:
        with tempfile.TemporaryDirectory() as d:
            with zipfile.ZipFile(apk_path) as z:
                _check_unpack_size(z)
                z.extractall(d)
            out = Path(d) / "gl.json"
            subprocess.run([gitleaks_bin, "detect", "--source", d, "--no-git",
                            "-f", "json", "-r", str(out), "--redact", "--exit-code", "0"],
                           capture_output=True, timeout=180)
            try:
                return json.loads(out.read_text())
            except (OSError, ValueError) as e:
                raise GitleaksSkipped(f"laporan gitleaks tak terbaca ({type(e).__name__})") from e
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
    ponytail: butuh konteks pemanggil (Blutter asm) untuk mendeteksinya dengan benar."""
    return bool(re.search(_LOC_STREAM_RX, txt))
