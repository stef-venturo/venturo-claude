#!/usr/bin/env python3
"""findings.json -> satu file HTML laporan (non-AI, gaya klasifikasi).

HTML = sumber. PDF = cetak dari browser (print-CSS + kaki halaman A4 di report.css).
Gaya disamakan dengan laporan apk-edge-test (masthead, kalimat pembuka, matriks, kartu temuan).
Stdlib only. Deterministik.

  python render.py findings.json -o report.html
  python render.py --selfcheck
"""
import argparse
import datetime
import html
import json
import re
import sys
from pathlib import Path

from ios.common import IOS_PLATFORM_LABEL, public

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
UNKNOWN_SEV_RANK = 9   # severity tak dikenal diurutkan paling akhir
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SOURCE_LABEL = {"androguard": "androguard", "libapp-strings": "string libapp.so",
                "dex-strings": "string kode DEX", "gitleaks": "gitleaks"}
# MSTG-<DOMAIN>-* -> halaman kategori OWASP MASVS v2 (diverifikasi live)
MASVS_PAGE = {
    "STORAGE": "05-MASVS-STORAGE", "CRYPTO": "06-MASVS-CRYPTO",
    "AUTH": "07-MASVS-AUTH", "NETWORK": "08-MASVS-NETWORK",
    "PLATFORM": "09-MASVS-PLATFORM", "CODE": "10-MASVS-CODE",
    "RESILIENCE": "11-MASVS-RESILIENCE", "PRIVACY": "12-MASVS-PRIVACY",
}


def esc(x):
    return html.escape("" if x is None else str(x))


def masvs_url(category):
    """MSTG-CRYPTO-2 -> URL halaman MASVS-CRYPTO. None kalau domain tak dikenal (mis. ARCH)."""
    parts = (category or "").split("-")
    page = MASVS_PAGE.get(parts[1]) if len(parts) >= 2 else None
    return f"https://mas.owasp.org/MASVS/{page}/" if page else None


def _counts(findings):
    c = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        c[sev] = c.get(sev, 0) + 1
    return c


def _cvss_label(vector: str | None) -> str:
    """Versi CVSS dari vektornya (`CVSS:3.1/...` -> v3.1): skor resmi advisory library bisa v3. Default v4.0."""
    m = re.match(r"CVSS:(\d\.\d)/", vector or "")
    return f"CVSS v{m.group(1)}" if m else "CVSS v4.0"


def _cvss_line(cv):
    """Skor CVSS + vektor + dasar penilaian. Aturan bersyarat = peringatan, bukan skor temuan."""
    if not cv:
        return ""
    head = (f'<b>Peringatan:</b> bila aturan aksesnya ternyata terbuka, skornya CVSS {esc(cv["score"])} '
            f'({esc(SEV_LABEL.get(cv["band"], cv["band"]))}).' if cv.get("conditional")
            else f'<b>{_cvss_label(cv.get("vector"))} {esc(cv["score"])}</b> ({esc(SEV_LABEL.get(cv["band"], cv["band"]))}).')
    return (f'<p class="cvss{" warn" if cv.get("conditional") else ""}">{head} {esc(cv.get("basis", ""))}'
            f'<br><code>{esc(cv["vector"])}</code></p>')


CONF_LABEL = {"confirmed": "Terkonfirmasi", "suspected": "Dugaan", "needs-dynamic": "Perlu uji dinamis"}
DOMAIN_LABEL = {"STORAGE": "Penyimpanan", "CRYPTO": "Kriptografi", "AUTH": "Autentikasi", "NETWORK": "Jaringan",
                "PLATFORM": "Platform", "CODE": "Kode", "RESILIENCE": "Ketahanan", "PRIVACY": "Privasi"}
OTHER_DOMAIN = "Lainnya"
CSS = (Path(__file__).parent / "report.css").read_text("utf-8")
FONT = ('<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
        '<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,300..800&display=swap" rel="stylesheet">')


BULAN = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]


def tgl_jam(iso):
    """2026-12-15T09:04:16+07:00 -> 15 Des 2026, 09:04 (UTC+7). Bukan ISO valid: tampil apa adanya."""
    try:
        dt = datetime.datetime.fromisoformat(str(iso))
    except ValueError:
        return str(iso or "")
    off = dt.utcoffset()
    zona = "" if off is None else " WIB" if off == datetime.timedelta(hours=7) else f" {dt:%z}"
    return f"{dt.day} {BULAN[dt.month - 1]} {dt.year}, {dt:%H:%M}{zona}"


def css_text(text):
    """Teks aman di dalam string CSS content:"..." (tanpa kutip, backslash, tag, baris baru)."""
    return re.sub(r"[\"'\\<>\r\n]", "", str(text or ""))


def page(title, foot, body):
    """Kerangka HTML bersama (APK/IPA, source, gabungan). foot = teks kaki halaman PDF."""
    return (f'<!doctype html>\n<html lang="id"><head><meta charset="utf-8">\n'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>{title}</title>\n{FONT}\n'
            f'<style>\n{CSS.replace("@@FOOT@@", css_text(foot))}</style></head>\n'
            f'<body><div class="sheet">\n{body}\n</div></body></html>\n')


def masthead(kind, title, version="", right=""):
    ver = f" <span>{version}</span>" if version else ""
    return f'<header class="mast"><p class="kind">{kind}</p><h1>{title}{ver}</h1>{right}</header>'


def meta_dl(rows):
    """rows: [(label, nilai sudah di-escape, mono?)]"""
    return '<dl class="meta">' + "".join(
        f'<div><dt>{k}</dt><dd{" class=mono" if mono else ""}>{v}</dd></div>' for k, v, mono in rows) + "</dl>"


def anchor(f):
    return "f-" + esc(str(f.get("id", "")).lower())


def _card(f):
    sev = f.get("severity", "info")
    pos = bool(f.get("positive"))
    key = "good" if pos else sev
    src = f.get("source", "")
    cat = f.get("category", "")
    url = masvs_url(cat)
    cat_html = f'<a href="{esc(url)}" target="_blank" rel="noopener">{esc(cat)}</a>' if url else esc(cat)
    meta = " · ".join(x for x in (cat_html, esc(f.get("cwe", "")), esc(SOURCE_LABEL.get(src, src))) if x)
    sev_lbl = "Baik" if pos else SEV_LABEL.get(sev, sev)
    conf = f.get("confidence", "")

    if f.get("why") and pos:
        why = f'<p class="benefit"><b>Kenapa baik:</b> {esc(f["why"])}</p>'
    elif f.get("why"):
        why = f'<p class="why">{esc(f["why"])}</p>'
    else:
        why = ""
    impact = f'<p class="impact"><b>Kalau dibiarkan:</b> {esc(f["impact"])}</p>' if f.get("impact") else ""
    cvss = _cvss_line(f.get("cvss"))
    if f.get("cvss_note"):
        cvss += f'<p class="cvss">{esc(f["cvss_note"])}</p>'

    loc = f'<p class="loc">{esc(f["location"])}</p>' if f.get("location") else ""
    ev = f'<p class="ev">{esc(f["evidence"])}</p>' if f.get("evidence") else ""
    pair = (f'<div class="pair"><div><h4>Bukti</h4>{loc}{ev or "<p>-</p>"}</div>'
            f'<div class="fix"><h4>{"Pertahankan" if pos else "Yang perlu dilakukan"}</h4>'
            f'<p>{esc(f.get("remediation", "")) or "-"}</p></div></div>')
    return (f'<article class="finding sev-{esc(key)}" data-sev="{esc(key)}" id="{anchor(f)}">'
            f'<header class="fhead"><span class="fid">{esc(f.get("id", ""))}</span><span class="sev">{esc(sev_lbl)}</span>'
            f'<span class="fsrc">{meta}</span><span class="fstatus">{esc(CONF_LABEL.get(conf, conf))}</span></header>'
            f'<div class="fbody"><h3>{esc(f.get("title", ""))}</h3>{impact}{why}{cvss}{pair}{_detail_block(f)}</div></article>')


def _detail_block(f):
    """Output mentah tool, bagian yang jadi ringkasan di-<mark>. Escape dulu, baru mark."""
    raw = f.get("detail")
    if not raw:
        return ""
    det = esc(raw)
    # highlight substring terpanjang dulu agar tidak merusak mark bersarang
    for h in sorted((h for h in f.get("highlight", []) if h), key=len, reverse=True):
        he = esc(h)
        if he and he in det:
            det = det.replace(he, "\x00" + he + "\x01")
    det = det.replace("\x00", "<mark>").replace("\x01", "</mark>")
    return (f'<details class="detail"><summary>Detail mentah (tool)</summary>'
            f'<pre>{det}</pre></details>')


SENS_LABEL = {"high": "Tinggi", "medium": "Sedang", "low": "Rendah"}
CTL_STATE = {"present": ("Ada", "ok"), "absent": ("Tidak ada", "no"), "unknown": ("Tak pasti", "unk")}


def _priority_summary(counts, code_limited):
    cr, hi, md = counts.get("critical", 0), counts.get("high", 0), counts.get("medium", 0)
    note = "<b>Analisis kode terbatas.</b> Hasil hanya mencakup bagian yang dapat diperiksa." if code_limited else ""
    if cr or hi:
        priority = f"<b>Ada {cr} temuan CRITICAL</b>" if cr else f"<b>Ada {hi} temuan prioritas tinggi</b>"
        if cr and hi:
            priority += f" dan <b>{hi} prioritas tinggi</b>"
        return f"{priority} yang perlu segera ditangani. {note}".rstrip()
    if code_limited:
        return note + (f" Ada <b>{md} hal berisiko sedang</b> untuk ditinjau." if md else "")
    if md:
        return f"Tidak ada temuan kritis; <b>{md} hal berisiko sedang</b> untuk ditinjau."
    return "<b>Tidak ada temuan berisiko tinggi/sedang</b> dari pindai statis."


def _exec_summary(view, counts, context, controls):
    """Kalimat pembuka (gaya 'verdict'): dibaca lebih dulu, bahasa awam."""
    lvl = context.get("level", "low")
    gaps = [c for c in controls if c.get("relevant") and c.get("state") == "absent"]
    parts = [_priority_summary(counts, view["code_limited"])]
    score_display = view["score_display"]
    if view["score_unit"]:
        parts.append(f"Skor postur keamanan statis {esc(score_display)}/100.")
    if lvl == "unknown":
        parts.append("Sensitivitas data belum dapat diperkirakan dari IPA.")
    else:
        parts.append(f"Data yang dipegang diperkirakan bersensitivitas {esc(SENS_LABEL.get(lvl, lvl).lower())}.")
    if any(c.get("id") == "rasp" and c.get("state") == "present" for c in controls):
        parts.append("App memakai proteksi runtime (RASP/anti-tamper): tahan terhadap root, "
                     "debugger, dan alat instrumentasi.")
    if gaps:
        parts.append("Kontrol yang diharapkan untuk app seperti ini namun belum ada: "
                     + ", ".join(esc(g["label"]) for g in gaps) + ".")
    return '<section class="execsum" aria-label="Ringkasan"><p class="verdict">' + " ".join(parts) + "</p></section>"


def _sensitivity_block(context):
    lvl = context.get("level", "low")
    chips = "".join(f'<span class="sigchip">{esc(s)}</span>' for s in context.get("signals", [])) \
        or '<span class="sigchip muted">tak ada sinyal data sensitif terdeteksi</span>'
    note = {"high": "Kontrol seperti pinning & secure storage DIHARAPKAN ada untuk app ini.",
            "medium": "Beberapa kontrol jaringan sebaiknya ada.",
            "low": "Kontrol berat (mis. certificate pinning) opsional untuk app ini."}.get(lvl, "")
    badge_cls = lvl if lvl in SENS_LABEL else "unknown"
    return (f'<div class="sens"><span class="sens-lbl">Sensitivitas data (perkiraan statis)</span>'
            f'<span class="sens-badge sens-b-{badge_cls}">{esc(SENS_LABEL.get(lvl, "Belum dinilai"))}</span></div>'
            f'<div class="sigs">{chips}</div><p class="sens-note">{esc(note)}</p>')


def _controls_block(controls, artifact="APK"):
    if not controls:
        return ""
    rows = []
    for c in controls:
        label, cls = CTL_STATE.get(c["state"], ("Tak pasti", "unk"))
        warn = c.get("relevant") and c["state"] == "absent"
        tag = '<span class="ctl-exp">diharapkan</span>' if warn else ""
        note = f'<span class="ctl-note">{esc(c["note"])}</span>' if c.get("note") else ""
        rows.append(f'<div class="ctl ctl-{cls}{" ctl-warn" if warn else ""}">'
                    f'<span class="res r-{cls}">{label}</span>'
                    f'<span class="ctl-lbl">{esc(c["label"])}{tag}</span>{note}</div>')
    return ('<div class="controls"><h3>Checklist kontrol keamanan</h3>' + "".join(rows) +
            f'<p class="ctl-legend">Tak pasti = tak bisa dipastikan dari {artifact} ini. '
            '<b>diharapkan</b> = penting untuk tingkat sensitivitas app ini.</p></div>')


def _context_section(sensitivity, controls):
    if not (sensitivity or controls):
        return ""
    return ('<section class="ctx-sec" aria-labelledby="h-ctx"><h2 id="h-ctx">Konteks app dan kontrol</h2>'
            f'{sensitivity}{controls}</section>')


def _endpoints_block(data):
    """Server backend sebagai SECTION. Hanya host + JUMLAH jalur API: daftar jalur sengaja tak
    ditampilkan (laporan bisa beredar, jangan jadi peta serangan; jalur dari string mentah juga
    tak bisa diandalkan)."""
    ep = data.get("endpoints") or {}
    hosts, n = ep.get("hosts") or [], ep.get("path_count") or 0
    if not hosts and not n:
        return ""
    host_html = "".join(f'<span class="ep-host">{esc(h)}</span>' for h in hosts) \
        or '<span class="muted">tak terdeteksi (mungkin di konfigurasi/runtime)</span>'
    ios = data.get("target", {}).get("platform") == "ios"
    if ios:
        source = esc(ep.get("path_source", "aplikasi"))
        path_note = (f'<p class="lede">{esc(str(n))} jalur API terbaca dari kode {source} di IPA. '
                     'Rincian jalur disembunyikan.</p>') if n else ""
    else:
        path_note = (
            f'<p class="lede">{n} jalur API terbaca dari APK. Daftarnya sengaja '
            'tidak ditampilkan: laporan ini bisa beredar, dan daftar jalur = peta untuk penyerang. '
            'Keamanan API harus dijaga di server (otorisasi per user), bukan dengan menyembunyikan alamat.</p>')
    return ('<section class="endpoints" aria-labelledby="h-ep"><h2 id="h-ep">Server backend</h2>'
            f'<p>Host: {host_html}</p>{path_note}</section>')


def _high_flag(counts):
    cr, hi = counts.get("critical", 0), counts.get("high", 0)
    if cr:
        return f'<span class="hichip">⚠ {cr} temuan CRITICAL' + (f' · {hi} HIGH' if hi else "") + '</span>'
    return f'<span class="hichip">⚠ {hi} temuan HIGH</span>' if hi else ""


def _domain(category):
    """MSTG-CRYPTO-2 / MASVS-NETWORK -> label domain MASVS untuk baris matriks."""
    parts = (category or "").split("-")
    return DOMAIN_LABEL.get(parts[1], OTHER_DOMAIN) if len(parts) >= 2 else OTHER_DOMAIN


def _matrix(vulns, goods, counts):
    """Satu kotak per temuan, dikelompokkan per domain MASVS; klik kotak = lompat ke kartunya."""
    allf = vulns + goods
    if not allf:
        return ""
    order = list(DOMAIN_LABEL.values()) + [OTHER_DOMAIN]
    rows = []
    for dom in order:
        fs = [f for f in allf if _domain(f.get("category")) == dom]
        if not fs:
            continue
        cells = "".join(
            f'<a class="cell c-{esc("good" if f.get("positive") else f.get("severity", "info"))}" href="#{anchor(f)}" '
            f'title="{esc(f.get("id", ""))}: {esc(f.get("title", ""))}"><span class="sr">{esc(f.get("id", ""))}</span></a>'
            for f in fs)
        berat = sum(1 for f in fs if not f.get("positive") and f.get("severity") in ("critical", "high"))
        note = f"{len(fs)} temuan" + (f", <b>{berat} berat</b>" if berat else "")
        rows.append(f'<div class="mrow"><span class="mlabel">{dom}</span><div class="cells">{cells}</div>'
                    f'<span class="mnote">{note}</span></div>')
    legend = "".join(f'<span><i class="c-{s}"></i>{SEV_LABEL[s]}, {counts.get(s, 0)}</span>'
                     for s in SEV_ORDER if counts.get(s, 0))
    if goods:
        legend += f'<span><i class="c-good"></i>Baik, {len(goods)}</span>'
    return (f'<section class="matrix" aria-label="Temuan per kategori OWASP MASVS">{"".join(rows)}'
            f'<div class="legend">{legend}</div></section>')


ANDROID_SCOPE = """<li><b>Tidak diperiksa:</b> proteksi runtime (FLAG_SECURE/anti-screenshot, deteksi root/tamper, mutabilitas PendingIntent), konfigurasi WebView saat berjalan, dan <i>aturan keamanan Firebase sebenarnya</i> (hanya bisa dipastikan dengan uji dinamis).</li>"""
IOS_SCOPE = (
    "<li><b>Tidak diperiksa:</b> efektivitas deteksi jailbreak, penyimpanan Keychain saat aplikasi "
    "berjalan, perilaku WKWebView, dan aturan akses Firebase di server.</li>"
)
DART_SCOPE = ("<li>Deteksi kripto/pinning/WebView berbasis pola pada string kode Dart: "
              "<b>keberadaan pola ≠ bukti pasti</b> implementasi aman/tidak.</li>")
DEX_SCOPE = ("<li>Deteksi kripto/secret/WebView/pinning berbasis string dan panggilan method di kode Kotlin/Java "
             "(tanpa decompile); library yang namanya diacak R8 ikut terbaca: <b>keberadaan pola ≠ bukti pasti</b>.</li>")
FOOT_HEAD = "<p>mobilescan, laporan klasifikasi statis (non-AI). Kategori: OWASP MASVS/MSTG. Nilai kredensial diredaksi.</p>"
FOOT_SCORE = """<p>Skor = 100 − Σ(penalti tingkat × faktor keyakinan); critical 25 / high 15 / medium 8 / low 3, dikali terkonfirmasi 1,0 · dugaan 0,5 · perlu uji dinamis 0,35.
Temuan positif &amp; info = 0. Ada critical: skor maks 60 (maks 50 bila terkonfirmasi/perlu uji dinamis); ada high: maks 85 (maks 70 bila terkonfirmasi/perlu uji dinamis). Skor adalah panduan, bukan vonis, baca temuannya.</p>"""
FOOT_CVSS = "<p>Tingkat aturan high/medium mengikuti pita skor CVSS v4.0 (FIRST): 9,0+ critical, 7,0+ high, 4,0+ medium, di bawahnya low.</p>"


def _footer(has_score):
    return f'<footer class="foot">{FOOT_HEAD}{FOOT_SCORE if has_score else ""}{FOOT_CVSS}</footer>'


def _ios_coverage_items(scan_meta):
    items = []
    for warning in scan_meta.get("plist_warnings", []):
        items.append(f"<li><b>Info.plist</b> · {esc(warning)}</li>")
    for key, label in (("dart", "String Dart"), ("macho", "Parser Mach-O utama"),
                       ("entitlements", "Entitlements dari signature"), ("gitleaks", "Gitleaks pada aset IPA")):
        check = scan_meta.get(key)
        if not check or check.get("applicable") is False:
            continue
        if check.get("ran"):
            source = check.get("source")
            status = f"Selesai ({esc(source)})" if source else "Selesai"
        else:
            status = esc(check.get("reason") or "Belum diperiksa.")
        items.append(f"<li><b>{label}</b> · {status}</li>")
    return "\n".join(items)


def _ios_encryption_notice(encrypted, main_encrypted, dart_encrypted):
    if not encrypted:
        return ""
    names = ", ".join(esc(name) for name in encrypted)
    if main_encrypted or dart_encrypted:
        notice = ('<div class="notice strong"><b>Analisis kode terbatas karena enkripsi FairPlay.</b> '
                  f'Pemeriksaan simbol dan string dilewati pada {names}. '
                  '<b>Temuan kode kosong BUKAN berarti aman.</b> Skor hanya mencakup bagian yang diperiksa. '
                  'Pindai IPA tanpa enkripsi hasil ekspor Xcode (Ad Hoc / Development) '
                  'atau artefak build tim sebelum diunggah ke TestFlight.</div>')
    else:
        notice = ('<div class="notice"><b>Framework terenkripsi.</b> '
                  f'Pemeriksaan simbol dan string dilewati pada {names}.</div>')
    return notice


def _ios_code_notice(scan_meta):
    encrypted = scan_meta.get("encrypted_binaries") or []
    limited = scan_meta.get("code_limited", bool(encrypted))
    main_encrypted = any("/" not in name for name in encrypted)
    dart_applicable = scan_meta.get("dart", {}).get("applicable", True)
    dart_encrypted = dart_applicable and "Frameworks/App.framework/App" in encrypted
    notice = _ios_encryption_notice(encrypted, main_encrypted, dart_encrypted)
    if limited:
        reasons = []
        for key, skipped in (("macho", main_encrypted), ("dart", dart_encrypted)):
            check = scan_meta.get(key) or {}
            if not skipped and check.get("ran") is False and check.get("reason"):
                reasons.append(esc(check["reason"]))
        if reasons:
            notice += ('<div class="notice strong"><b>Analisis kode iOS terbatas.</b> '
                       + " ".join(reasons) + ' Skor hanya mencakup bagian yang diperiksa.</div>')
    return notice


NOTICE_IPA_LEGACY = ('<div class="notice"><b>Dipindai dengan versi lama.</b> '
                     'Versi tersebut belum menghitung skor untuk IPA ini. '
                     'Pindai ulang IPA dengan versi terbaru untuk mendapatkan skor.</div>')
NOTICE_DEX_LEGACY = ('<div class="notice"><b>Dipindai dengan versi lama.</b>'
                     'Kode Kotlin/Java belum dianalisis dan skor belum dihitung. Pindai ulang APK ini.</div>')
NOTICE_DEX_BLIND = ('<div class="notice"><b>Kode Kotlin/Java tidak terbaca.</b>'
                    'DEX tidak ada atau melebihi batas ukuran analisis, jadi temuan kripto, secret di kode, '
                    'WebView, pinning, dan obfuscation belum dinilai.</div>')
NOTICE_LIBAPP_LARGE = ('<div class="notice"><b>Kode Dart tidak dianalisis.</b>'
                       'libapp.so melebihi batas ukuran analisis (512 MB), jadi temuan kripto, pinning, '
                       'server backend, dan obfuscation belum dinilai.</div>')
NOTICE_LIBAPP_ABSENT = ('<div class="notice"><b>Kode Dart tidak terbaca.</b>'
                        'APK ini tidak memuat libapp.so (biasanya build debug), jadi temuan kripto, pinning, '
                        'server backend, dan obfuscation belum dinilai. Pindai APK build rilis.</div>')


def _cross_platform_notice(t, summary):
    """App lintas platform: sebut framework dan alasan tanpa skor (FEI-143)."""
    if not t.get("cross_platform"):
        return ""
    return (f'<div class="notice strong"><b>Tanpa skor: app {esc(" + ".join(t["cross_platform"]))}.</b>'
            f'{esc(_sentence(summary.get("unscored_reason") or ""))}</div>')


def _sentence(text):
    return text[:1].upper() + text[1:] + ("." if text and not text.endswith(".") else "")


def _platform_notice(t, tool_list, legacy_native=False):
    """Jelaskan laporan lama tanpa skor atau kode aplikasi yang tidak terbaca."""
    if t.get("platform") == "ios":
        return NOTICE_IPA_LEGACY if legacy_native else ""
    if not t.get("flutter"):
        if legacy_native:   # JSON dari versi sebelum DEX dibaca: kodenya memang tak pernah dicoba
            return NOTICE_DEX_LEGACY
        return "" if "dex-strings" in tool_list else NOTICE_DEX_BLIND
    if "libapp-strings" in tool_list:
        return ""
    return NOTICE_LIBAPP_LARGE if t.get("libapp_too_large") else NOTICE_LIBAPP_ABSENT


def _secret_notice(scan_meta, ios):
    notice = ""
    gl = scan_meta.get("gitleaks") or {}
    if ios and "dart" not in scan_meta and gl.get("ran") is False:
        notice += ('<div class="notice strong"><b>Scan secret TIDAK dijalankan dengan Gitleaks.</b> '
                   f'Alasan: {esc(gl.get("reason") or "tidak diketahui")}.</div>')
    elif not ios and gl.get("requested") and not gl.get("ran"):
        notice += ('<div class="notice strong"><b>Scan secret TIDAK dijalankan.</b>'
                   f'gitleaks diminta tapi tak jalan ({esc(gl.get("reason") or "alasan tak diketahui")}). '
                   'Temuan secret kosong karena scanner tak jalan, <b>BUKAN</b> berarti tak ada secret.</div>')

    return notice + _secret_exclusions(gl)


def _secret_exclusions(gl):
    if not gl.get("ran") or not gl.get("not_scanned"):
        return ""
    return ('<div class="notice"><b>Tidak terbaca oleh scan secret.</b>"0 secret" hanya berlaku untuk '
            'file yang bisa dibaca gitleaks. Yang tidak terbaca: '
            + "; ".join(esc(x) for x in gl["not_scanned"]) + ".</div>")


def _must_check_notice(data, artifact):
    """Aturan akses backend: tak terlihat dari APK, dampaknya seluruh data -> tampil paling atas."""
    mc = data.get("must_check") or []
    if not mc:
        return ""
    return ('<div class="notice strong"><b>Wajib dicek: aturan akses backend.</b>'
            f'Tidak bisa dilihat dari {artifact}, tapi kalau terbuka data bisa diakses orang luar.<ul>'
            + "".join(f'<li><b>{esc(m["title"])}</b> ({esc(m["id"])}): {esc(m["steps"])}'
                      + (f' <b>Bila ternyata terbuka: CVSS {esc(m["cvss_if_open"])} (Critical).</b>'
                         if m.get("cvss_if_open") else "") + '</li>'
                      for m in mc) + '</ul></div>')


def _notices(data, t, artifact, tool_list):
    ios = t.get("platform") == "ios"
    scan_meta = data.get("scan_meta") or {}
    summary = data.get("summary", {})
    # Laporan lama belum menyimpan alasan saat target native tidak diberi skor.
    unscored = summary.get("score") is None if ios else summary.get("in_scope") is False
    legacy_native = unscored and not t.get("flutter") and not summary.get("unscored_reason")
    notice = _cross_platform_notice(t, summary) + _platform_notice(t, tool_list, legacy_native)
    if ios:
        notice += _ios_code_notice(scan_meta)
    notice += _secret_notice(scan_meta, ios) + _must_check_notice(data, artifact)
    from history import html_block
    return notice + html_block(data.get("previous_scan"))   # perbandingan dengan scan sebelumnya (riwayat lokal)


def _split_findings(allf):
    """(temuan masalah urut severity lalu ID, temuan postur baik)."""
    vulns = sorted((f for f in allf if not f.get("positive")),
                   key=lambda f: (SEV_ORDER.get(f.get("severity", "info"), UNKNOWN_SEV_RANK), f.get("id", "")))
    goods = [f for f in allf if f.get("positive")]
    return vulns, goods


def _score_labels(in_scope, raw_score, code_limited):
    """(angka skor, keterangan, satuan /100). Di luar cakupan → tak ada angka /100."""
    if not in_scope or raw_score is None:
        return "—", "Di luar cakupan", ""
    return str(raw_score), "Skor cakupan terbatas" if code_limited else "Skor keamanan", "<small>/100</small>"


def _report_view(data, t):
    """Nilai turunan yang dipakai beberapa bagian laporan."""
    ios = t.get("platform") == "ios"
    in_scope = data.get("summary", {}).get("in_scope", ios or t.get("flutter", True))
    coverage = data.get("scan_meta") or {}
    code_limited = ios and coverage.get("code_limited", bool(coverage.get("encrypted_binaries")))
    artifact = "IPA" if ios else "APK"
    display, cap, unit = _score_labels(in_scope, data.get("summary", {}).get("score"), code_limited)
    if ios and not unit:
        cap = "Tanpa skor"
    return {"in_scope": in_scope, "ios": ios, "code_limited": code_limited, "artifact": artifact,
            "score_display": display, "score_cap": cap, "score_unit": unit,
            "app": esc(t.get("app_name") or t.get("package") or artifact)}


def _posture_html(data, v, counts):
    """(ringkasan eksekutif, konteks sensitivitas + kontrol, daftar endpoint); kosong bila tak ada konteks."""
    context = data.get("context") or {"level": "low", "signals": []}
    controls = data.get("controls") or []
    posture = v["in_scope"] and bool(data.get("context"))
    execsum = ""
    if posture:
        execsum = _exec_summary(v, counts, context, controls)
    elif v["code_limited"]:
        execsum = f'<div class="notice strong">{_priority_summary(counts, True)}</div>'
    show_sensitivity = posture and (not v["ios"] or context.get("level") != "unknown")
    ctx = _context_section(_sensitivity_block(context) if show_sensitivity else "",
                           _controls_block(controls, v["artifact"]) if posture else "")
    return execsum, ctx, _endpoints_block(data) if v["in_scope"] else ""


def _head_html(t, v, counts):
    right = (f'<div class="score"><span class="n">{esc(v["score_display"])}{v["score_unit"]}</span>'
             f'<span class="cap">{v["score_cap"]}</span>{_high_flag(counts) if v["in_scope"] else ""}</div>')
    return masthead(f"Laporan pindai keamanan statis {v['artifact']} · mobilescan", v["app"],
                    esc(t.get("version_name") or ""), right)


def _counts_text(counts):
    return ", ".join(f"{counts.get(s, 0)} {SEV_LABEL[s].lower()}" for s in SEV_ORDER if counts.get(s, 0)) or "Tidak ada"


def _meta_html(t, scan, v, counts):
    # platform_label/sdk_label: diisi bridge iOS supaya meta tak ketulis "SDK min/target" ala Android
    platform = t.get("platform_label") or ("Flutter" if t.get("flutter") else "Android native (Kotlin/Java)")
    if v["ios"]:
        platform = IOS_PLATFORM_LABEL
    return meta_dl([
        ("Paket", esc(t.get("package", "")), True),
        ("Versi", esc(t.get("version_name") or "—"), False),
        ("SDK", esc(t.get("sdk_label") or f'min {t.get("min_sdk", "?")} / target {t.get("target_sdk", "?")}'), False),
        ("Platform", esc(platform), False),
        ("Tools", esc(", ".join(scan.get("static_tools", [])) or "—"), False),
        ("Tanggal", esc(tgl_jam(scan.get("timestamp", ""))), False),
        ("Temuan", esc(_counts_text(counts)), False),
        ("Skor", f"{esc(v['score_display'])}{'/100' if v['score_unit'] else ''}", False),
    ])


def _findings_html(vulns, code_limited):
    lede = (f"{len(vulns)} temuan, diurutkan dari yang paling berat. Status menunjukkan keyakinan: terkonfirmasi, "
            "dugaan, atau perlu uji dinamis. Temuan dugaan dan perlu uji dinamis harus dicek orang dulu sebelum jadi tiket.")
    cards = "".join(_card(f) for f in vulns) if vulns else ""
    empty_findings = "Tidak ada temuan pada bagian yang diperiksa." if code_limited else "Tidak ada temuan."
    return (f'<section class="findings-sec" aria-labelledby="h-findings"><h2 id="h-findings">Temuan</h2>'
            f'<p class="lede">{lede if vulns else empty_findings}</p>{cards}</section>')


def _good_html(goods):
    return ('<section class="good-sec" aria-labelledby="h-good"><h2 id="h-good">Postur baik, sudah benar</h2>'
            '<p class="lede">Hal yang sudah dikerjakan dengan benar. Pertahankan di rilis berikutnya.</p>'
            + "".join(_card(f) for f in goods) + "</section>") if goods else ""


def _ios_scope(target, meta):
    items = IOS_SCOPE + _ios_coverage_items(meta)
    markers = target.get("technologies")
    if markers is None:
        return items  # Laporan lama belum mencatat deteksi teknologi.
    labels = [esc(marker["label"]) for marker in markers.values()]
    items += "<li>Indikasi komponen: " + (", ".join(labels) or "belum teridentifikasi") + ".</li>"
    limited = [esc(markers[key]["label"]) for key in meta.get("detection_only", []) if key in markers]
    if limited:
        items += "<li>Belum ada analisis khusus untuk " + ", ".join(limited) + ".</li>"
    return items


def _scope_html(data, t, ios):
    scope_items = _ios_scope(t, data.get("scan_meta") or {}) if ios else ANDROID_SCOPE
    return f"""<section class="scope" aria-labelledby="h-scope"><h2 id="h-scope">Cakupan dan batasan</h2>
  <ul>
    <li><b>Statis saja</b>: aplikasi tidak dijalankan; perilaku runtime &amp; sisi server tidak diuji.</li>
    {scope_items}
    {DART_SCOPE if t.get("flutter") else DEX_SCOPE if t.get("platform") != "ios" else ""}
  </ul></section>"""


def _check_android_native(data) -> None:
    """APK Android native: diberi skor, tanpa banner bila DEX terbaca, banner jujur bila tidak."""
    tgt = {**data["target"], "flutter": False}
    data = {**data, "summary": {**data["summary"], "in_scope": True}}
    dex = render({**data, "target": tgt, "scan": {**data["scan"], "static_tools": ["androguard", "dex-strings"]}})
    assert "39<small>/100</small>" in dex and '<div class="notice' not in dex, "APK native ber-DEX dinilai, tanpa banner"
    assert "Android native (Kotlin/Java)" in dex and "kode Kotlin/Java" in dex, "platform & cakupan native"
    blind = render({**data, "target": tgt, "scan": {**data["scan"], "static_tools": ["androguard"]}})
    assert "Kode Kotlin/Java tidak terbaca" in blind, "DEX tak terbaca harus jujur"
    old = render({**data, "target": tgt, "summary": {**data["summary"], "in_scope": False, "score": None}})
    assert "Di luar cakupan" in old and "Dipindai dengan versi lama" in old, "JSON native lama: tanpa skor, banner jujur"
    assert "Kode Kotlin/Java tidak terbaca" not in old, "JSON lama bukan berarti DEX gagal dibaca"
    rn = render({**data, "target": {**tgt, "cross_platform": ["React Native"]},
                 "scan": {**data["scan"], "static_tools": ["androguard", "dex-strings"]},
                 "summary": {**data["summary"], "in_scope": False, "score": None,
                             "unscored_reason": "app dibuat dengan React Native: logika <b>JS</b>"}})
    assert "Tanpa skor: app React Native.</b>App dibuat dengan React Native: logika &lt;b&gt;JS&lt;/b&gt;." in rn, \
        "banner lintas platform: framework + alasan, di-escape"
    assert "versi lama" not in rn and "/100" not in rn.split("</header>")[0], "lintas platform bukan JSON lama"


def render(data):
    data = public(data)   # jaring pengaman: teks berbentuk key/token tak sampai ke HTML
    t = data.get("target", {})
    scan = data.get("scan", {})
    vulns, goods = _split_findings(data.get("findings", []))
    counts = data.get("summary", {}).get("counts") or _counts(vulns)
    v = _report_view(data, t)
    execsum, ctx, endpoints_html = _posture_html(data, v, counts)
    body = (f"{_head_html(t, v, counts)}\n<main>\n{execsum}\n{_matrix(vulns, goods, counts)}\n{_meta_html(t, scan, v, counts)}\n"
            f"{_notices(data, t, v['artifact'], scan.get('static_tools', []))}\n{ctx}\n{endpoints_html}\n"
            f"{_findings_html(vulns, v['code_limited'])}\n{_good_html(goods)}\n{_scope_html(data, t, v['ios'])}\n</main>\n"
            f"{_footer(bool(v['score_unit']))}")
    artifact = v["artifact"]
    foot = f"{t.get('app_name') or t.get('package') or artifact} {t.get('version_name') or ''}, laporan pindai statis {artifact}"
    return page(f"mobilescan · {v['app']}", foot, body)


def _selfcheck_fixture():
    return {
        "target": {"app_name": "T", "package": "x.y", "version_name": "1", "flutter": True,
                   "min_sdk": 24, "target_sdk": 36},
        "scan": {"static_tools": ["androguard", "libapp-strings"], "timestamp": "now"},
        "summary": {"score": 39, "counts": {"high": 1, "medium": 2, "low": 1, "info": 1}, "rasp": True},
        "context": {"level": "high", "signals": ["punya endpoint login/auth/token", "akses lokasi"]},
        "controls": [
            {"id": "pinning", "label": "Certificate pinning (anti-MITM)", "state": "absent", "relevant": True, "note": ""},
            {"id": "cleartext", "label": "Blokir trafik HTTP polos (cleartext)", "state": "present", "relevant": True, "note": ""},
            {"id": "secure_storage", "label": "Secure storage untuk data sensitif", "state": "unknown", "relevant": False, "note": "tak bisa dicek: tak ada libapp.so"},
            {"id": "rasp", "label": "Proteksi runtime (RASP/anti-tamper)", "state": "present", "relevant": True, "note": ""},
        ],
        "endpoints": {"hosts": ["api.x.y"], "path_count": 2},
        "findings": [
            {"id": "F1", "source": "libapp-strings", "severity": "high", "confidence": "suspected",
             "category": "MSTG-CRYPTO-2", "cwe": "CWE-326", "title": "AES/CBC",
             "location": "libapp.so", "evidence": "CBC <b>no mac</b>", "remediation": "GCM",
             "detail": "line1 AES_CBC_PKCS7Padding here\nline2 <evil> plain",
             "highlight": ["AES_CBC_PKCS7Padding"], "why": "high karena tanpa MAC",
             "impact": "data bisa diubah diam-diam"},
            {"id": "F2", "source": "libapp-strings", "severity": "medium", "confidence": "suspected",
             "category": "MSTG-STORAGE-3", "title": "PII", "location": "Dart",
             "evidence": "setUser", "remediation": "anon"},
            {"id": "F3", "source": "androguard", "severity": "info", "confidence": "confirmed",
             "category": "MSTG-CODE-2", "title": "Non-debuggable", "location": "Manifest",
             "evidence": "ok", "remediation": "keep", "positive": True, "why": "tak bisa attach debugger"},
        ],
    }


def _check_cards(out):
    """Kartu temuan: escape, urutan severity, detail, highlight, why/impact."""
    assert "<!doctype html>" in out
    assert "&lt;b&gt;no mac&lt;/b&gt;" in out, "evidence not escaped"  # XSS guard
    assert out.count('<article class="finding ') == 3
    assert "data-sev=\"high\"" in out and "data-sev=\"medium\"" in out
    assert "Postur baik" in out and 'data-sev="good"' in out, "positive section missing"
    assert 'class="sev">Baik<' in out and '<p class="benefit">' in out, "positive card styling missing"
    assert out.index('data-sev="medium"') < out.index('Postur baik'), "positives not after vulns"
    assert "string libapp.so" in out, "source must be labelled honestly"
    assert "Server backend" in out and "api.x.y" in out and "2 jalur API" in out, "backend section missing"
    assert "/api/v1/login" not in out, "daftar jalur API tak boleh tampil di laporan"
    assert out.index('data-sev="high"') < out.index('data-sev="medium"'), "not sorted by sev"
    assert "<details class=\"detail\">" in out, "detail block missing"
    assert "<mark>AES_CBC_PKCS7Padding</mark>" in out, "highlight not applied"
    assert "&lt;evil&gt;" in out, "detail not escaped"  # XSS guard in raw detail
    assert '<p class="why">high karena tanpa MAC</p>' in out, "why line missing"
    assert "Kalau dibiarkan:" in out and "data bisa diubah diam-diam" in out, "impact line missing"
    assert 'href="https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/"' in out, "MASVS link missing"


def _check_posture(out):
    """Ringkasan, sensitivitas, kontrol, meta, matriks, skor."""
    assert '<section class="execsum"' in out and "Ringkasan" in out, "exec summary missing"
    assert "RASP/anti-tamper" in out and "frida" not in out.lower(), "RASP summary must not mention dynamic tooling"
    assert 'sens-b-high' in out and "Tinggi" in out, "sensitivity block missing"
    assert "punya endpoint login/auth/token" in out, "sensitivity signal missing"
    assert 'class="ctl ctl-no ctl-warn"' in out, "relevant+absent control must warn (pinning)"
    assert "diharapkan" in out, "expected-control tag missing"
    assert "aibox" not in out and "Lapisan AI" not in out and "uji dinamis</h2>" not in out, "AI/dynamic UI must be gone"
    assert tgl_jam("2026-12-15T09:04:16+07:00") == "15 Des 2026, 09:04 WIB" and tgl_jam("now") == "now", "format tanggal"
    assert masvs_url("MSTG-ARCH-2") is None, "ARCH should not link"
    assert "<dt>Platform</dt><dd>Flutter<" in out, "platform meta wrong"
    assert 'class="cell c-high" href="#f-f1"' in out and 'id="f-f1"' in out, "matrix cell must link to its card"
    assert ">Kriptografi<" in out and ">Kode<" in out, "matrix rows per MASVS domain"
    assert "39<small>/100</small>" in out, "score must stay on masthead"


def _check_notices(data, out):
    """Banner jujur per jenis target; skor hanya bila dinilai."""
    # notice: IPA lama tanpa skor; flutter rilis → tak ada banner; tanpa libapp.so → banner jujur
    nat = render({**data, "target": {**data["target"], "flutter": False, "platform": "ios"},
                  "summary": {**data["summary"], "in_scope": False, "score": None}})
    assert "Tanpa skor" in nat and "/100" not in nat.split("</header>")[0], "IPA lama tanpa skor tidak menampilkan /100"
    _check_android_native(data)
    assert "Ctrl-P" not in out and "needs-dynamic</code>" not in out, "kaki laporan: tanpa sisa yang tak relevan"
    assert "Skor = 100" in out and "Skor = 100" not in nat, "rumus skor hanya bila ada skor"
    assert "Kotlin/Java" not in out, "catatan app native jangan muncul di app Flutter"
    assert "temuan HIGH" in out, "in-scope app with a high finding must flag HIGH on cover"
    assert 'class="hichip"' not in nat, "native (no score) must not show HIGH chip"
    assert '<div class="notice' not in out, "flutter release scan should have no notice banner"
    dbg = render({**data, "scan": {**data["scan"], "static_tools": ["androguard"]}})
    assert "Kode Dart tidak terbaca" in dbg, "no libapp.so must show an honest banner"
    huge = render({**data, "target": {**data["target"], "libapp_too_large": True},
                   "scan": {**data["scan"], "static_tools": ["androguard"]}})
    assert "melebihi batas ukuran" in huge and "build debug" not in huge, "libapp besar bukan build debug"
    # gitleaks diminta tapi tak jalan → banner jujur
    gln = render({**data, "scan_meta": {"gitleaks": {"requested": True, "ran": False, "reason": "biner absen"}}})
    assert "Scan secret TIDAK dijalankan" in gln, "gitleaks-not-run must surface in report"


def _selfcheck():
    data = _selfcheck_fixture()
    out = render(data)
    _check_cards(out)
    _check_posture(out)
    _check_notices(data, out)
    assert _cvss_label("CVSS:3.1/AV:N/AC:L") == "CVSS v3.1" and _cvss_label("CVSS:4.0/AV:N") == "CVSS v4.0", \
        "label versi CVSS mengikuti vektor (skor advisory library bisa v3)"
    assert _cvss_label(None) == _cvss_label("v") == "CVSS v4.0"
    print("selfcheck OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings", nargs="?", help="findings.json")
    ap.add_argument("-o", "--out", help="output .html (default: stdout)")
    ap.add_argument("--selfcheck", action="store_true")
    a = ap.parse_args()
    if a.selfcheck:
        _selfcheck()
        return
    if not a.findings:
        ap.error("butuh findings.json atau --selfcheck")
    data = json.loads(Path(a.findings).read_text(encoding="utf-8"))
    out = render(data)
    if a.out:
        Path(a.out).write_text(out, encoding="utf-8")
        print(f"tulis {a.out} ({len(data.get('findings', []))} temuan)")
    else:
        sys.stdout.write(out)


if __name__ == "__main__":
    main()
