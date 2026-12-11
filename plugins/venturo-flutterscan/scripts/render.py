#!/usr/bin/env python3
"""findings.json -> satu file HTML laporan (non-AI, gaya klasifikasi).

HTML = sumber. PDF = Ctrl-P di browser (print-CSS sudah diatur).
Stdlib only. Deterministik.

  python render.py findings.json -o report.html
  python render.py --selfcheck
"""
import argparse
import html
import json
import sys
from pathlib import Path

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEV_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SOURCE_LABEL = {"androguard": "androguard", "blutter": "Blutter", "libapp-strings": "string libapp.so",
                "gitleaks": "gitleaks"}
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
    c = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info")
        c[sev] = c.get(sev, 0) + 1
    return c


def _card(f):
    sev = f.get("severity", "info")
    pos = bool(f.get("positive"))
    src = f.get("source", "")
    cat = f.get("category", "")
    url = masvs_url(cat)
    cat_badge = (f'<a class="badge cat" href="{esc(url)}" target="_blank" rel="noopener">{esc(cat)} ↗</a>'
                 if url else f'<span class="badge cat">{esc(cat)}</span>')
    first_badge = ('<span class="badge good">✓ Baik</span>' if pos
                   else f'<span class="badge sev-{esc(sev)}">{esc(SEV_LABEL.get(sev, sev))}</span>')
    badges = [first_badge,
        f'<span class="badge conf">{esc(f.get("confidence", ""))}</span>',
        cat_badge]
    if f.get("cwe"):
        badges.append(f'<span class="badge cwe">{esc(f["cwe"])}</span>')
    if src:
        badges.append(f'<span class="badge src">{esc(SOURCE_LABEL.get(src, src))}</span>')

    rows = [
        ("Lokasi", esc(f.get("location", "")), "mono"),
        ("Bukti", esc(f.get("evidence", "")), "mono evidence"),
        ("Remediasi", esc(f.get("remediation", "")), ""),
    ]

    body = "".join(
        f'<div class="row"><div class="k">{k}</div>'
        f'<div class="v {cls}">{v}</div></div>'
        for k, v, cls in rows if v
    )
    fid = esc(f.get("id", ""))
    title = esc(f.get("title", ""))
    detail = _detail_block(f)
    if f.get("why") and pos:
        why = f'<p class="benefit"><b>Kenapa baik:</b> {esc(f["why"])}</p>'
    elif f.get("why"):
        why = f'<p class="why">{esc(f["why"])}</p>'
    else:
        why = ""
    impact = (f'<p class="impact"><b>Kalau dibiarkan:</b> {esc(f["impact"])}</p>'
              if f.get("impact") else "")
    return f'''<article class="finding" data-sev="{esc("good" if pos else sev)}">
      <header class="fh">
        <span class="fid">{fid}</span>
        <h3>{title}</h3>
      </header>
      <div class="badges">{"".join(badges)}</div>
      {impact}
      {why}
      <div class="rows">{body}</div>
      {detail}
    </article>'''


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
CTL_STATE = {"present": ("✓", "ok"), "absent": ("✗", "no"), "unknown": ("?", "unk")}


def _exec_summary(score_display, in_scope, counts, context, controls):
    """Ringkasan eksekutif — kalimat awam yang dibaca lebih dulu."""
    lvl = context.get("level", "low")
    gaps = [c for c in controls if c.get("relevant") and c.get("state") == "absent"]
    parts = []
    if in_scope and score_display not in ("—", None):
        parts.append(f"Skor postur keamanan statis <b>{esc(score_display)}/100</b>.")
    hi, md = counts.get("high", 0), counts.get("medium", 0)
    if hi:
        parts.append(f"Ada <b>{hi} temuan prioritas tinggi</b> yang perlu segera ditangani.")
    elif md:
        parts.append(f"Tidak ada temuan kritis; <b>{md} hal berisiko sedang</b> untuk ditinjau.")
    else:
        parts.append("Tidak ada temuan berisiko tinggi/sedang dari pindai statis.")
    parts.append(f"Data yang dipegang diperkirakan <b>bersensitivitas {SENS_LABEL.get(lvl, lvl).lower()}</b>.")
    if any(c.get("id") == "rasp" and c.get("state") == "present" for c in controls):
        parts.append("App memakai <b>proteksi runtime (RASP/anti-tamper)</b>: tahan terhadap root, "
                     "debugger, dan alat instrumentasi.")
    if gaps:
        parts.append("Kontrol yang <b>diharapkan untuk app seperti ini namun belum ada</b>: "
                     + ", ".join(esc(g["label"]) for g in gaps) + ".")
    return '<section class="execsum"><h2>Ringkasan</h2><p>' + " ".join(parts) + "</p></section>"


def _sensitivity_block(context):
    lvl = context.get("level", "low")
    chips = "".join(f'<span class="sigchip">{esc(s)}</span>' for s in context.get("signals", [])) \
        or '<span class="sigchip muted">tak ada sinyal data sensitif terdeteksi</span>'
    note = {"high": "Kontrol seperti pinning & secure storage DIHARAPKAN ada untuk app ini.",
            "medium": "Beberapa kontrol jaringan sebaiknya ada.",
            "low": "Kontrol berat (mis. certificate pinning) opsional untuk app ini."}.get(lvl, "")
    return (f'<section class="sens sens-{lvl}"><div class="sens-head">'
            f'<span class="sens-lbl">Sensitivitas data (perkiraan statis)</span>'
            f'<span class="sens-badge sens-b-{lvl}">{SENS_LABEL.get(lvl, lvl)}</span></div>'
            f'<div class="sigs">{chips}</div><p class="sens-note">{esc(note)}</p></section>')


def _controls_block(controls):
    if not controls:
        return ""
    rows = []
    for c in controls:
        icon, cls = CTL_STATE.get(c["state"], ("?", "unk"))
        warn = c.get("relevant") and c["state"] == "absent"
        tag = '<span class="ctl-exp">diharapkan</span>' if warn else ""
        note = f'<span class="ctl-note">{esc(c["note"])}</span>' if c.get("note") else ""
        rows.append(f'<div class="ctl ctl-{cls}{" ctl-warn" if warn else ""}">'
                    f'<span class="ctl-ic">{icon}</span>'
                    f'<span class="ctl-lbl">{esc(c["label"])}{tag}</span>{note}</div>')
    return ('<section class="controls"><h2>Checklist kontrol keamanan</h2>'
            '<div class="ctl-grid">' + "".join(rows) + '</div>'
            '<p class="ctl-legend">✓ ada · ✗ tidak ada · ? belum dicek (butuh <code>--full</code>). '
            '<b>diharapkan</b> = penting untuk tingkat sensitivitas app ini.</p></section>')


def _endpoints_block(data):
    """Peta endpoint sebagai SECTION (hasil panen statis) — bukan kebenam di detail satu temuan."""
    ep = data.get("endpoints") or {}
    paths, hosts = ep.get("paths") or [], ep.get("hosts") or []
    if not paths and not hosts:
        return ""
    srcnote = {"blutter": "dari RE Blutter (akurat)",
               "strings": "dari string mentah (fallback, bisa berisik)"}.get(ep.get("source"), "")
    host_html = "".join(f'<span class="ep-host">{esc(h)}</span>' for h in hosts) \
        or '<span class="muted">tak terdeteksi (mungkin di konfigurasi/runtime)</span>'
    style = ('<style>.eptbl{width:100%;border-collapse:collapse;font-size:13px;margin-top:6px}'
             '.eptbl th,.eptbl td{text-align:left;padding:4px 8px;border-bottom:1px solid var(--line2)}'
             '.eptbl th{color:var(--muted);font-weight:600}.eptbl code{font-size:12px}'
             '.ep-host{display:inline-block;background:var(--pre);border:1px solid var(--line2);'
             'border-radius:4px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12px}'
             '.ep-ul{columns:2;font-size:13px}@media(max-width:560px){.ep-ul{columns:1}}</style>')
    m = ep.get("map") or {}
    eps = m.get("endpoints") or []
    n = len(eps) if eps else len(paths)
    hdr = (style + '<section class="endpoints"><h2 class="sec" style="color:var(--navy);border-top-color:var(--line)">'
           f'Peta endpoint — {n} jalur</h2><p>Host backend: {host_html}'
           + (f' · <span class="muted">{esc(srcnote)}</span>' if srcnote else "") + "</p>")
    # statis → method/auth belum diketahui; tampilkan daftar jalur unik, bukan kolom tanda-tanya
    items = [e["path"] for e in eps] if eps else paths
    rows = "".join(f"<li><code>{esc(p)}</code></li>" for p in items)
    body = (f'<details class="ep-list"><summary>Lihat {len(items)} jalur</summary>'
            f'<ul class="ep-ul">{rows}</ul></details>') if items else ""
    hint = ('<p class="muted" style="font-size:13px">Ini kandidat <b>statis</b>: baru jalur + host. '
            '<b>Verb (GET/POST) &amp; butuh-login belum diketahui</b> dari analisis statis; '
            'cocokkan dengan kontrak API backend.</p>')
    return hdr + body + hint + "</section>"


def render(data):
    t = data.get("target", {})
    scan = data.get("scan", {})
    allf = data.get("findings", [])
    vulns = sorted((f for f in allf if not f.get("positive")),
                   key=lambda f: (SEV_ORDER.get(f.get("severity", "info"), 9), f.get("id", "")))
    goods = [f for f in allf if f.get("positive")]
    counts = data.get("summary", {}).get("counts") or _counts(vulns)
    summary = data.get("summary", {})
    in_scope = summary.get("in_scope", True) and t.get("flutter", True)
    raw_score = summary.get("score")
    if not in_scope or raw_score is None:   # native / di luar cakupan → tak ada angka /100
        score_display, score_cap = "—", "Di luar cakupan"
    else:
        score_display, score_cap = str(raw_score), "Skor Keamanan"
    tools = ", ".join(scan.get("static_tools", []))
    if t.get("flutter") and t.get("dart_version"):
        platform = f"Flutter · Dart {t['dart_version']}"
    elif t.get("flutter"):
        platform = "Flutter"
    else:
        platform = "Native (non-Flutter)"

    tool_list = scan.get("static_tools", [])
    if not t.get("flutter"):
        notice = ('<div class="notice strong"><b>Aplikasi native — bukan Flutter.</b>'
                  'Pindai ini hanya <b style="display:inline">permukaan</b> (manifest, resources, secret). '
                  'Kode aplikasi (DEX/Kotlin) <b style="display:inline">tidak dibongkar/dianalisis</b> — '
                  'Blutter khusus Flutter. Skor &amp; temuan hanya mencakup yang diperiksa, bukan logika aplikasi.</div>')
    elif "blutter" not in tool_list:
        notice = ('<div class="notice"><b>Mode cepat — kode Dart belum di-RE.</b>'
                  'libapp.so belum dibongkar dengan Blutter, jadi temuan kripto, daftar endpoint, dan '
                  'obfuscation belum dinilai. Jalankan dengan <code>--full</code> untuk analisis penuh.</div>')
    else:
        notice = ""

    gl = (data.get("scan_meta") or {}).get("gitleaks") or {}
    if gl.get("requested") and not gl.get("ran"):
        notice += ('<div class="notice strong"><b>Scan secret TIDAK dijalankan.</b>'
                   f'gitleaks diminta tapi tak jalan ({esc(gl.get("reason") or "alasan tak diketahui")}). '
                   'Temuan secret kosong karena scanner tak jalan — <b style="display:inline">BUKAN</b> berarti tak ada secret.</div>')

    mc = data.get("must_check") or []
    if mc:   # aturan akses backend: tak terlihat dari APK, dampaknya seluruh data -> tampil paling atas
        notice += ('<div class="notice strong"><b>Wajib dicek: aturan akses backend.</b>'
                   'Tidak bisa dilihat dari APK, tapi kalau terbuka seluruh data bisa diakses orang luar.<ul>'
                   + "".join(f'<li><b style="display:inline">{esc(m["title"])}</b> ({esc(m["id"])}): {esc(m["steps"])}</li>'
                             for m in mc) + '</ul></div>')

    pills = "".join(
        f'<button class="pill sev-{s}" data-f="{s}">'
        f'<b>{counts.get(s,0)}</b> {SEV_LABEL[s]}</button>'
        for s in ("high", "medium", "low", "info")
    )
    if goods:
        pills += f'<button class="pill good" data-f="good"><b>{len(goods)}</b> Baik</button>'
    cards = "\n".join(_card(f) for f in vulns)
    if goods:
        cards += ('\n<h2 class="sec good-sec" data-sev="good">✓ Postur baik — sudah benar</h2>\n'
                  + "\n".join(_card(f) for f in goods))
    app = esc(t.get("app_name") or t.get("package") or "APK")

    context = data.get("context") or {"level": "low", "signals": []}
    controls = data.get("controls") or []
    execsum = _exec_summary(score_display, in_scope, counts, context, controls) if in_scope else ""
    sensitivity = _sensitivity_block(context) if in_scope else ""
    controls_html = _controls_block(controls) if in_scope else ""
    endpoints_html = _endpoints_block(data) if in_scope else ""

    return TEMPLATE.format(
        app=app,
        execsum=execsum,
        sensitivity=sensitivity,
        controls=controls_html,
        endpoints=endpoints_html,
        pkg=esc(t.get("package", "")),
        version=esc(t.get("version_name") or "—"),
        dart=esc(platform),
        sdk=esc(f'min {t.get("min_sdk","?")} / target {t.get("target_sdk","?")}'),
        tools=esc(tools or "—"),
        ts=esc(scan.get("timestamp", "")),
        score=esc(score_display),
        score_unit=("<small>/100</small>" if in_scope and raw_score is not None else ""),
        score_cap=score_cap,
        high_flag=(f'<div class="hichip">⚠ {counts.get("high", 0)} temuan HIGH</div>'
                   if in_scope and counts.get("high", 0) > 0 else ""),
        total=len(allf),
        notice=notice,
        pills=pills,
        cards=cards,
    )


TEMPLATE = """<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>flutterscan — {app}</title>
<style>
  :root{{
    --navy:#1f4e79; --navy-dark:#0f2a4a; --navy-mid:#24425f; --accent:#2b6aa3; --accent-lt:#6fb1e8;
    --bg:#eef1f5; --card:#fff; --ink:#1a1a1a; --muted:#6b7685; --muted2:#8a94a3;
    --line:#c8d3e0; --line2:#e3e8ef; --pre:#f6f8fa; --preln:#e1e4e8;
    --high:#c0392b; --medium:#c47a08; --low:#9a8400; --info:#2b6aa3; --good:#2e8b50;
    --head:"Open Sans","Segoe UI",Roboto,"Noto Sans",system-ui,sans-serif;
    --mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;
  }}
  *{{box-sizing:border-box}}
  body{{margin:0;background:var(--bg);color:var(--ink);
    font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;
    -webkit-print-color-adjust:exact;print-color-adjust:exact}}
  .wrap{{max-width:920px;margin:0 auto;padding:26px 18px 80px}}
  /* --- cover band (gaya dokumen serah terima) --- */
  .cover{{position:relative;overflow:hidden;border-radius:14px;margin-bottom:20px;
    background:linear-gradient(160deg,#0f2a4a 0%,#1f4e79 70%,#2b6aa3 100%);
    color:#fff;padding:30px 30px 26px}}
  .cover .eyebrow{{font-size:11px;letter-spacing:.24em;text-transform:uppercase;
    color:#b9cde3;font-weight:600}}
  .cover h1{{margin:12px 0 0;font-family:var(--head);font-size:31px;font-weight:700;
    line-height:1.12;max-width:72%}}
  .cover .rule{{width:58px;height:3px;background:var(--accent-lt);border-radius:2px;margin:14px 0 10px}}
  .cover .sub{{font-size:14px;font-weight:300;color:#e3edf7}}
  .cover .scorebox{{position:absolute;top:26px;right:30px;text-align:right}}
  .cover .scorebox .n{{font-family:var(--head);font-size:46px;font-weight:700;line-height:1}}
  .cover .scorebox .n small{{font-size:16px;font-weight:400;color:#b9cde3}}
  .cover .scorebox .cap{{font-size:9.5px;letter-spacing:.18em;text-transform:uppercase;
    color:#b9cde3;margin-top:4px}}
  .cover .scorebox .hichip{{display:inline-block;margin-top:7px;background:#e0564a;color:#fff;
    font-size:11px;font-weight:700;padding:2px 9px;border-radius:999px;letter-spacing:.02em}}
  /* --- strip meta --- */
  .meta{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 40px;
    margin:0 0 16px;background:var(--card);border:1px solid var(--line);border-radius:12px;
    padding:6px 18px}}
  .meta>div{{display:flex;justify-content:space-between;gap:14px;align-items:baseline;
    padding:8px 0;border-bottom:1px solid var(--line2)}}
  .meta>div:last-child, .meta>div:nth-last-child(2):nth-child(odd){{border-bottom:none}}
  .mk{{color:var(--muted);font-size:12px;font-weight:600}}
  .mv{{color:var(--ink);font-size:13px;text-align:right;word-break:break-word}}
  .mv.mono{{font-family:var(--mono);font-size:12px}}
  /* --- toolbar / pills --- */
  .toolbar{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 18px}}
  .toolbar .lbl{{font-size:12px;color:var(--muted);margin-right:2px}}
  .pill{{border:1px solid var(--line);background:#fff;border-radius:999px;
    padding:5px 13px;font-size:13px;cursor:pointer;color:var(--navy)}}
  .pill b{{font-size:14px}}
  .pill[aria-pressed="true"]{{outline:2px solid currentColor;outline-offset:1px;font-weight:600}}
  .sev-high{{color:var(--high)}} .sev-medium{{color:var(--medium)}}
  .sev-low{{color:var(--low)}} .sev-info{{color:var(--info)}} .pill.good{{color:var(--good)}}
  /* --- kartu temuan --- */
  .finding{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--muted);
    border-radius:10px;padding:16px 18px;margin:12px 0}}
  .finding[data-sev="high"]{{border-left-color:var(--high)}}
  .finding[data-sev="medium"]{{border-left-color:var(--medium)}}
  .finding[data-sev="low"]{{border-left-color:var(--low)}}
  .finding[data-sev="info"]{{border-left-color:var(--info)}}
  .finding[data-sev="good"]{{border-left-color:var(--good)}}
  .fh{{display:flex;align-items:baseline;gap:10px}}
  .fh h3{{margin:0;font-family:var(--head);font-size:16px;font-weight:700;color:var(--navy-mid)}}
  .fid{{font-family:var(--mono);font-size:12px;color:var(--muted2)}}
  .badges{{display:flex;flex-wrap:wrap;gap:6px;margin:9px 0 12px}}
  .badge{{font-size:11.5px;padding:2px 9px;border-radius:5px;font-weight:600;
    background:#eef2f7;color:#3a4a5c;border:1px solid var(--line)}}
  .badge.sev-high{{background:#fdecea;color:var(--high);border-color:#f3c7c1}}
  .badge.sev-medium{{background:#fbf1df;color:#9a5f06;border-color:#ecd9b2}}
  .badge.sev-low{{background:#f9f6da;color:#7d6c00;border-color:#e6dda4}}
  .badge.sev-info{{background:#e7eff8;color:var(--info);border-color:#c6d9ec}}
  .badge.good{{background:#e6f4ea;color:#1e7a3c;border-color:#bfe3cb}}
  .badge.src{{background:var(--navy-mid);color:#fff;border-color:var(--navy-mid)}}
  a.badge.cat{{text-decoration:none;color:var(--navy)}}
  a.badge.cat:hover{{background:#dbe5f1;border-color:#aec3da}}
  .impact{{margin:0 0 9px;padding:9px 12px;border-left:3px solid var(--medium);
    background:#fbf3e3;border-radius:0 6px 6px 0;font-size:13.5px;color:#4a3b1e}}
  .impact b{{color:#8a5a00}}
  .finding[data-sev="high"] .impact{{border-left-color:var(--high);background:#fdf0ee}}
  .finding[data-sev="high"] .impact b{{color:var(--high)}}
  .finding[data-sev="info"] .impact{{border-left-color:var(--info);background:#eaf1f8}}
  .finding[data-sev="info"] .impact b{{color:var(--info)}}
  .why{{margin:0 0 11px;padding:6px 11px 0;font-size:12.5px;color:var(--muted);font-style:italic}}
  .benefit{{margin:0 0 9px;padding:9px 12px;border-left:3px solid var(--good);
    background:#e9f5ee;border-radius:0 6px 6px 0;font-size:13.5px;color:#245c37}}
  .benefit b{{color:#1e7a3c}}
  h2.sec{{margin:32px 0 6px;font-family:var(--head);font-size:16px;font-weight:700;color:var(--good);
    border-top:2px solid #cfe9d8;padding-top:16px}}
  .row{{display:grid;grid-template-columns:120px 1fr;gap:4px 14px;padding:4px 0}}
  .row .k{{color:var(--muted);font-size:13px}}
  .v.mono{{font-family:var(--mono);font-size:12.5px;word-break:break-word}}
  .v.evidence{{background:var(--pre);border:1px solid var(--preln);border-radius:6px;padding:6px 9px}}
  details.detail{{margin-top:10px;border-top:1px dashed var(--line);padding-top:8px}}
  details.detail summary{{cursor:pointer;font-size:12.5px;color:var(--muted);user-select:none}}
  details.detail summary:hover{{color:var(--navy)}}
  details.detail[open] summary{{margin-bottom:8px;color:var(--navy);font-weight:600}}
  details.detail pre{{margin:0;background:var(--pre);color:#24292f;border:1px solid var(--preln);
    border-radius:7px;padding:11px 13px;font-family:var(--mono);font-size:12px;line-height:1.5;
    overflow-x:auto;white-space:pre-wrap;word-break:break-word}}
  details.detail mark{{background:#ffe08a;color:#3a2e00;border-radius:3px;padding:0 2px;font-weight:600}}
  .notice{{border-radius:10px;padding:12px 16px;margin:0 0 16px;font-size:13.5px;
    border:1px solid #f0d8a8;border-left:4px solid var(--medium);background:#fdf4e3;color:#5a4414}}
  .notice.strong{{border-color:#f0c2bb;border-left-color:var(--high);background:#fdeeec;color:#5f241c}}
  .notice b{{display:block;margin-bottom:3px;font-size:13.5px}}
  .scope{{margin-top:8px}}
  .scope ul{{margin:4px 0 0;padding-left:20px;color:#3a4a5c;font-size:13px}}
  .scope li{{margin:5px 0}}
  .scope b{{color:var(--navy-mid)}}
  footer{{margin-top:30px;padding-top:14px;border-top:1px solid var(--line);
    color:var(--muted);font-size:11.5px;text-align:center}}
  @media (max-width:600px){{
    .meta{{grid-template-columns:1fr}} .row{{grid-template-columns:1fr}} .row .k{{font-weight:600}}
    .cover h1{{max-width:100%;font-size:26px}}
    .cover .scorebox{{position:static;text-align:left;margin-top:14px}}
    .cover .scorebox .n{{font-size:38px}}
  }}
  /* --- ringkasan eksekutif --- */
  .execsum{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);
    border-radius:10px;padding:12px 18px;margin:0 0 16px}}
  .execsum h2{{margin:0 0 4px;font-family:var(--head);font-size:13px;letter-spacing:.06em;
    text-transform:uppercase;color:var(--accent)}}
  .execsum p{{margin:0;font-size:14.5px;line-height:1.6;color:#2a3744}}
  /* --- sensitivitas --- */
  .sens{{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin:0 0 14px}}
  .sens-head{{display:flex;align-items:center;gap:10px;margin-bottom:8px}}
  .sens-lbl{{font-size:12px;font-weight:600;color:var(--muted)}}
  .sens-badge{{font-size:12px;font-weight:700;padding:2px 11px;border-radius:999px}}
  .sens-b-high{{background:#fdecea;color:var(--high)}}
  .sens-b-medium{{background:#fbf1df;color:#9a5f06}}
  .sens-b-low{{background:#e6f4ea;color:#1e7a3c}}
  .sens-low{{border-left:4px solid var(--good)}} .sens-medium{{border-left:4px solid var(--medium)}}
  .sens-high{{border-left:4px solid var(--high)}}
  .sigs{{display:flex;flex-wrap:wrap;gap:6px}}
  .sigchip{{font-size:12px;padding:3px 10px;border-radius:6px;background:#eef2f7;color:#3a4a5c;border:1px solid var(--line)}}
  .sigchip.muted{{color:var(--muted2);font-style:italic}}
  .sens-note{{margin:9px 0 0;font-size:12.5px;color:var(--muted)}}
  /* --- checklist kontrol --- */
  .controls{{margin:0 0 16px}}
  .controls h2{{margin:0 0 9px;font-family:var(--head);font-size:15px;font-weight:700;color:var(--navy-mid)}}
  .ctl-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}}
  .ctl{{display:flex;align-items:baseline;gap:9px;background:var(--card);border:1px solid var(--line);
    border-radius:8px;padding:9px 12px;font-size:13.5px;flex-wrap:wrap}}
  .ctl-ic{{font-weight:700;width:14px;text-align:center}}
  .ctl-ok .ctl-ic{{color:var(--good)}} .ctl-no .ctl-ic{{color:var(--muted2)}} .ctl-unk .ctl-ic{{color:var(--muted2)}}
  .ctl-warn{{border-color:#f0c2bb;background:#fdeeec}} .ctl-warn .ctl-ic{{color:var(--high)}}
  .ctl-lbl{{color:#2a3744;font-weight:500}}
  .ctl-exp{{margin-left:7px;font-size:10.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
    color:#fff;background:var(--high);padding:1px 7px;border-radius:999px;vertical-align:middle}}
  .ctl-note{{flex-basis:100%;font-size:11.5px;color:var(--muted);padding-left:23px}}
  .ctl-legend{{margin:8px 0 0;font-size:11.5px;color:var(--muted)}}
  @media (max-width:600px){{.ctl-grid{{grid-template-columns:1fr}}}}
  @media print{{
    .controls .ctl-legend{{display:none}}
    body{{background:#fff}} .toolbar{{display:none}}
    .finding, .meta, .cover{{break-inside:avoid;box-shadow:none}}
    details.detail > pre{{display:block !important}}
  }}
</style></head><body><div class="wrap">
<header class="cover">
  <div class="scorebox"><div class="n">{score}{score_unit}</div><div class="cap">{score_cap}</div>{high_flag}</div>
  <div class="eyebrow">Laporan Pindai Statis · flutterscan</div>
  <h1>{app}</h1>
  <div class="rule"></div>
  <div class="sub">Analisis Keamanan Statis APK — klasifikasi non-AI (OWASP MASVS/MSTG)</div>
</header>
<section class="meta">
  <div><span class="mk">Paket</span><span class="mv mono">{pkg}</span></div>
  <div><span class="mk">Versi</span><span class="mv">{version}</span></div>
  <div><span class="mk">SDK</span><span class="mv">{sdk}</span></div>
  <div><span class="mk">Platform</span><span class="mv">{dart}</span></div>
  <div><span class="mk">Tools</span><span class="mv">{tools}</span></div>
  <div><span class="mk">Tanggal</span><span class="mv">{ts}</span></div>
</section>
{execsum}
{notice}
{sensitivity}
{controls}
{endpoints}
<div class="toolbar">
  <span class="lbl">Saring:</span>
  <button class="pill" data-f="all" aria-pressed="true"><b>{total}</b> Semua</button>
  {pills}
</div>
{cards}
<section class="scope">
  <h2 class="sec" style="color:var(--navy);border-top-color:var(--line)">Cakupan &amp; batasan</h2>
  <ul>
    <li><b>Statis saja</b> — aplikasi tidak dijalankan; perilaku runtime &amp; sisi server tidak diuji.</li>
    <li><b>Tidak diperiksa:</b> proteksi runtime (FLAG_SECURE/anti-screenshot, deteksi root/tamper, mutabilitas PendingIntent), konfigurasi WebView saat berjalan, dan <i>aturan keamanan Firebase sebenarnya</i> (hanya bisa dipastikan dengan uji dinamis).</li>
    <li><b>Aplikasi native</b> (non-Flutter): kode DEX/Kotlin tidak dibongkar — Blutter khusus Dart/Flutter.</li>
    <li>Temuan <code>needs-dynamic</code>/<code>suspected</code> adalah indikasi, <b>perlu konfirmasi</b> manual atau pengujian dinamis.</li>
    <li>Deteksi kripto/pinning/WebView berbasis pola pada hasil RE — <b>keberadaan pola ≠ bukti pasti</b> implementasi aman/tidak.</li>
  </ul>
</section>
<footer>flutterscan — laporan klasifikasi statis (non-AI). Kategori: OWASP MASVS/MSTG. Nilai kredensial diredaksi.
Skor = 100 − Σ(penalti severity × faktor keyakinan); high 15 / medium 8 / low 3, dikali confirmed 1,0 · suspected 0,5 · needs-dynamic 0,35.
Temuan positif &amp; info = 0. Skor adalah panduan, bukan vonis — baca temuannya. Cetak ke PDF via Ctrl-P.</footer>
</div>
<script>
  const pills=[...document.querySelectorAll('.pill')];
  const cards=[...document.querySelectorAll('.finding, .sec')];
  pills.forEach(p=>p.onclick=()=>{{
    const f=p.dataset.f;
    pills.forEach(x=>x.setAttribute('aria-pressed', x===p));
    cards.forEach(c=>c.style.display=(f==='all'||c.dataset.sev===f)?'':'none');
  }});
</script>
</body></html>"""


def _selfcheck():
    data = {
        "target": {"app_name": "T", "package": "x.y", "version_name": "1", "flutter": True,
                   "dart_version": "3.10.8", "min_sdk": 24, "target_sdk": 36},
        "scan": {"static_tools": ["androguard", "blutter"], "timestamp": "now"},
        "summary": {"score": 39, "counts": {"high": 1, "medium": 2, "low": 1, "info": 1}, "rasp": True},
        "context": {"level": "high", "signals": ["punya endpoint login/auth/token", "akses lokasi"]},
        "controls": [
            {"id": "pinning", "label": "Certificate pinning (anti-MITM)", "state": "absent", "relevant": True, "note": ""},
            {"id": "cleartext", "label": "Blokir trafik HTTP polos (cleartext)", "state": "present", "relevant": True, "note": ""},
            {"id": "secure_storage", "label": "Secure storage untuk data sensitif", "state": "unknown", "relevant": False, "note": "butuh --full"},
            {"id": "rasp", "label": "Proteksi runtime (RASP/anti-tamper)", "state": "present", "relevant": True, "note": ""},
        ],
        "endpoints": {"paths": ["/api/v1/login", "/me/orders/{id}"], "hosts": ["api.x.y"], "source": "blutter",
                      "map": {"endpoints": [
                          {"method": "?", "path": "/api/v1/login", "source": "static", "auth": "unknown", "count": 0, "hosts": []},
                          {"method": "?", "path": "/me/orders/{id}", "source": "static", "auth": "unknown", "count": 0, "hosts": []}],
                          "counts": {"total": 2, "static_only": 2}, "static_hosts": ["api.x.y"]}},
        "findings": [
            {"id": "F1", "source": "blutter", "severity": "high", "confidence": "suspected",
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
    out = render(data)
    assert "<!doctype html>" in out
    assert "&lt;b&gt;no mac&lt;/b&gt;" in out, "evidence not escaped"  # XSS guard
    assert out.count('class="finding"') == 3
    assert "data-sev=\"high\"" in out and "data-sev=\"medium\"" in out
    assert "Postur baik" in out and 'data-sev="good"' in out, "positive section missing"
    assert "✓ Baik" in out and '<p class="benefit">' in out, "positive card styling missing"
    assert out.index('data-sev="medium"') < out.index('Postur baik'), "positives not after vulns"
    assert "string libapp.so" in out, "fallback source must be labelled honestly, not as Blutter"
    assert "Peta endpoint" in out and "/me/orders/{id}" in out and "api.x.y" in out, "endpoint section missing"
    assert "belum diketahui" in out, "static endpoint hint missing"
    assert out.index('data-sev="high"') < out.index('data-sev="medium"'), "not sorted by sev"
    assert "<details class=\"detail\">" in out, "detail block missing"
    assert "<mark>AES_CBC_PKCS7Padding</mark>" in out, "highlight not applied"
    assert "&lt;evil&gt;" in out, "detail not escaped"  # XSS guard in raw detail
    assert '<p class="why">high karena tanpa MAC</p>' in out, "why line missing"
    assert "Kalau dibiarkan:" in out and "data bisa diubah diam-diam" in out, "impact line missing"
    assert 'href="https://mas.owasp.org/MASVS/06-MASVS-CRYPTO/"' in out, "MASVS link missing"
    assert '<section class="execsum">' in out and "Ringkasan" in out, "exec summary missing"
    assert "RASP/anti-tamper" in out and "frida" not in out.lower(), "RASP summary must not mention dynamic tooling"
    assert 'sens-b-high' in out and "Tinggi" in out, "sensitivity block missing"
    assert "punya endpoint login/auth/token" in out, "sensitivity signal missing"
    assert 'class="ctl ctl-no ctl-warn"' in out, "relevant+absent control must warn (pinning)"
    assert "diharapkan" in out, "expected-control tag missing"
    assert "aibox" not in out and "Lapisan AI" not in out and "uji dinamis</h2>" not in out, "AI/dynamic UI must be gone"
    assert masvs_url("MSTG-ARCH-2") is None, "ARCH should not link"
    assert "Platform</span><span class=\"mv\">Flutter · Dart 3.10.8" in out, "platform meta wrong"
    # notice: native → banner kuat; flutter+blutter → tak ada banner; fallback string → banner mode cepat
    nat = render({**data, "target": {**data["target"], "flutter": False},
                  "summary": {**data["summary"], "in_scope": False, "score": None}})
    assert '<div class="notice strong">' in nat, "native app must show surface-only banner"
    assert "Di luar cakupan" in nat and "/100" not in nat.split("</header>")[0], "native must hide /100 score"
    assert "temuan HIGH" in out, "in-scope app with a high finding must flag HIGH on cover"
    assert '<div class="hichip">' not in nat, "native (no score) must not show HIGH chip"
    assert '<div class="notice' not in out, "flutter full scan should have no notice banner"
    lite = render({**data, "scan": {**data["scan"], "static_tools": ["androguard", "libapp-strings"]}})
    assert "Mode cepat" in lite, "string fallback must show the quick-mode banner"
    # gitleaks diminta tapi tak jalan → banner jujur
    gln = render({**data, "scan_meta": {"gitleaks": {"requested": True, "ran": False, "reason": "biner absen"}}})
    assert "Scan secret TIDAK dijalankan" in gln, "gitleaks-not-run must surface in report"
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
