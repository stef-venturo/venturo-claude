"""Selfcheck akurasi secret & URL (FEI-158, FEI-161): ID dari isi key PEM, batas 5/10 hanya tampilan, ID lama
dipetakan di riwayat tanpa membawa tanda dicek aman, awalan key dikenal selalu disamarkan, host URL.
Nilai palsu dirakit acak saat runtime dan tak pernah dicetak: file ini sendiri tak boleh terbaca
sebagai kredensial, dan pesan assert tidak memuat nilai."""
from __future__ import annotations

import base64
import json
import re
import secrets
import string
from pathlib import Path

import facts
import gitleaks_run
import history
import merge
import rules_dart
import rules_dex
from findings import Findings
from ios.common import mask_random

_UP = string.ascii_uppercase + string.digits
_ALNUM = string.ascii_letters + string.digits
PER_TYPE, SHOWN, MAX_AIZA = facts.SECRETS_SHOWN_PER_TYPE, facts.SECRETS_SHOWN, facts.MAX_DART_KEYS
AWS_TAIL, AIZA_TAIL, GHP_TAIL, SB_TAIL, PIN_LEN = 16, 35, 36, 30, 8   # panjang ekor format key asli
KEY_BYTES, PEM_LINE = 600, 64          # ~ RSA 4096 dalam base64, baris PEM standar
TRUNCATED = 300                        # potongan blok PEM tanpa END (isi lebih dari facts.PEM_MIN_DATA)
JWT_PARTS, PIN_BYTES = (40, 60, 43), 32           # bentuk JWT & pin sha256 (bukan key PEM)
NARROW, SHORT_WRAP, ED25519_BYTES = 32, 16, 48   # bungkus tak standar; key Ed25519 PKCS8 ~48 byte
SCORE, SHUFFLES = 50, 5               # skor riwayat bebas; kali acak urutan gitleaks
DASHES = "-" * 5   # header/END PEM dirakit saat tes jalan: teks utuh di file ini terbaca pemindai secret sebagai key
OLD_PEM_RX = DASHES + "BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY" + DASHES


def _begin(kind: str = "") -> str:
    return f"{DASHES}BEGIN {kind}PRIVATE KEY{DASHES}"


def _end(kind: str = "") -> str:
    return f"{DASHES}END {kind}PRIVATE KEY{DASHES}"


def _rand(chars: str, n: int) -> str:
    return "".join(secrets.choice(chars) for _ in range(n))


def _aws() -> str:
    return "AKIA" + _rand(_UP, AWS_TAIL - 1) + secrets.choice(string.digits)   # key asli praktis selalu berangka


def _pem(kind: str = "RSA ", sep: str = "\n", width: int = PEM_LINE, body: str | None = None) -> str:
    body = body or base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()
    lines = [body[i:i + width] for i in range(0, len(body), width)]
    return sep.join([_begin(kind), *lines, _end(kind)])


def _old_embedded_content(txt: str) -> str | None:
    """Rumus production sebelum FEI-158 (salinan): PEM = header saja, 5 per jenis, 10 total."""
    rx = [r for _, r in facts._SECRET_RX] + [OLD_PEM_RX]
    old = [gitleaks_run.value_digest(m) for r in rx for m in sorted(set(re.findall(r, txt)))[:PER_TYPE]]
    return gitleaks_run.values_content(old[:SHOWN])


def _embedded(txt: str) -> dict:
    F = Findings()
    rules_dart.embedded_secret_finding(facts._facts_from_text(txt), F)
    assert len(F.items) == 1, "satu temuan secret tertanam"
    return F.items[0]


def _check_pem_digest() -> None:
    """Digest dari isi key: key beda = digest beda, format beda = digest sama."""
    a, b = _pem(), _pem()
    one, two = facts.scan_embedded_secrets(f"x\n{a}\ny"), facts.scan_embedded_secrets(f"x\n{b}\ny")
    assert [s["type"] for s in one] == [facts.PEM_LABEL] and one[0]["digest"], "key PEM utuh terbaca"
    assert one[0]["digest"] != two[0]["digest"], "key PEM beda -> digest beda (dulu sama: header saja)"
    lit = facts.scan_embedded_secrets('"' + a.replace("\n", "\\n") + '"')
    assert [s["digest"] for s in lit] == [one[0]["digest"]], "key sama, `\\n` tertulis -> digest sama"
    assert len(facts.scan_embedded_secrets(f"{a}\n{a}")) == 1, "key sama dua kali = satu key"
    # audit final: bungkus sempit dan `\\n` berlapis tetap key utuh dengan digest yang sama
    body = base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()
    ed = base64.b64encode(secrets.token_bytes(ED25519_BYTES)).decode()   # key pendek, bungkus sempit (audit)
    forms = [_pem(body=body), _pem(body=body, width=NARROW), _pem(body=body, sep="\\\\n"), _pem(body=body, sep="\\u000a"), _pem(body=body, sep="\\u000A"),
             _pem(body=body, sep="\\t"), _pem(body=body.replace("/", "\\/"), sep="\\n")]
    assert not facts.scan_embedded_secrets(_pem(body=ed, width=SHORT_WRAP))[0].get("header_only"), "Ed25519 sempit = key"
    got = [facts.scan_embedded_secrets(f) for f in forms]
    assert all(len(g) == 1 and not g[0].get("header_only") and not g[0].get("unreadable") for g in got), "format lain = key utuh"
    assert len({g[0]["digest"] for g in got}) == 1, "key sama, bungkus / escape beda -> digest sama"


def _check_pem_odd_formats() -> None:
    """Audit: bentuk simpan tak lazim tetap key utuh, bukan header saja yang tandanya bisa menutupi key."""
    body = base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()
    js = '["' + _pem(body=body, sep='","') + '"].join("\\n")'
    odd = [js, _pem(body=body, sep='\\n" + "'), _pem(body=body, sep="&#10;"), _pem(body=body, sep="%0A"),
           _pem(body=body, sep="\\u000A")]
    hdr_only = _embedded(_begin("RSA "))["id"]
    for f in odd:
        got = facts.scan_embedded_secrets(f)
        assert len(got) == 1 and not got[0].get("header_only") and not got[0].get("unreadable"), "bentuk tak lazim = key"
        assert _embedded(f)["id"] != hdr_only, "key tak lazim tak boleh ber-ID sama dengan header saja"
    assert facts.scan_embedded_secrets(js)[0]["digest"] == facts.scan_embedded_secrets(_pem(body=body))[0]["digest"], \
        "array JS = key yang sama"


def _check_pem_orphan_end() -> None:
    """Audit: header ditulis terpotong ("BEGIN RSA " + "PRIVATE KEY") tak dikenali, tapi END yang didahului
    data key tetap mengubah ID (tak boleh tertutup tanda header saja); konstanta END library tak membuat temuan."""
    body = base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()
    split = _pem(body=body).replace(_begin("RSA "), f'{DASHES}BEGIN RSA " + "PRIVATE KEY{DASHES}')
    got = facts.scan_embedded_secrets(split)
    assert len(got) == 1 and got[0].get("unreadable"), "header terpotong + END = key tak utuh"
    hdr = _begin()
    assert _embedded(f"{hdr}\nx\n{split}")["id"] != _embedded(hdr)["id"], "tanda header saja tak menutupi key ini"
    jwt = ".".join("eyJ" + _rand(_ALNUM, n) + "1" for n in JWT_PARTS)
    aiza = " ".join("AIza" + _rand(_ALNUM, AIZA_TAIL - 1) + "7" for _ in range(2))
    pins = "\n".join("sha256/" + base64.b64encode(secrets.token_bytes(PIN_BYTES)).decode() for _ in range(2))
    for const in (_end(), f"PKCS8 key\nInvalid key format please retry\n{_end('RSA ')}",
                  f"{jwt}\nkeyFormat\n{_end()}", f"{aiza}\napiKey.\n{_end()}",
                  f"{pins}\npinning.\n{_end()}"):
        assert not [x for x in facts.scan_embedded_secrets(const) if x["type"] == facts.PEM_LABEL], \
            "konstanta END library (data lain tak menempel): tak ada temuan PEM"
    lib_pair = f"{_begin()}\nPrivateKeyParameter\nRSAKeyGenerator\n{_end()}"
    assert facts.scan_embedded_secrets(lib_pair)[0].get("header_only"), "pasangan konstanta library = header saja"
    assert facts.scan_embedded_secrets(f"{_begin()}\nsep\n{_end()}")[0].get("header_only")


def _check_pem_partial() -> None:
    """Blok terpotong = tak terbaca (tak boleh dicek aman); header tanpa isi = konstanta (boleh)."""
    a, b = _pem(), _pem()
    cut = facts.scan_embedded_secrets(a[:TRUNCATED])
    assert len(cut) == 1 and cut[0]["unreadable"], "blok tanpa END = tak terbaca"
    mix = facts.scan_embedded_secrets(a[:TRUNCATED] + "\n" + b)
    assert sorted(bool(s.get("unreadable")) for s in mix) == [False, True], "potongan + key utuh = dua entri"
    assert facts.scan_embedded_secrets(b)[0]["digest"] in {s["digest"] for s in mix}, "potongan tak menelan key sesudahnya"
    assert facts.scan_embedded_secrets(_pem(width=NARROW)[:TRUNCATED])[0].get("unreadable"), "terpotong bungkus 32 = tak terbaca"
    cut_u = facts.scan_embedded_secrets(_pem(sep="\\u000A")[:TRUNCATED])
    assert cut_u[0].get("unreadable"), "terpotong dengan pemisah \\u000A = tak terbaca"
    ec = facts.scan_embedded_secrets(_pem("EC ").replace("END EC", "END RSA"))
    assert ec[0].get("unreadable"), "jenis END tak cocok = tak terbaca"
    msg = "Invalid private key format please provide a valid key in PKCS8 encoding and try again later"
    for const in (f"{_begin()}\n{_end()}", f"{_begin('RSA ')}\nprivateKey\nRSA",
                  f"{_begin()}\n{msg}\n{msg}", f"{_begin()}\n" + "A" * KEY_BYTES,
                  f"{_begin()}\nPrivateKeyParameter\nRSAKeyGenerator\nAsymmetricKeyPairGenerator\nKeyFactory",
                  f"{_begin('RSA ')}\nSHA256WithRSAEncryption\nSHA384WithRSAEncryption\nSHA512WithRSAEncryption\nPKCS1v15Encoding"):
        hdr = facts.scan_embedded_secrets(const)
        assert len(hdr) == 1 and hdr[0].get("header_only") and not hdr[0].get("unreadable"), "header tanpa isi = konstanta"
        assert "no_mark" not in _embedded(const) and "tanpa isi key" in _embedded(const)["detail"], "konstanta boleh dicek aman"
    assert _embedded(f"{_begin()}\n" + a)["id"] != _embedded(_begin())["id"], \
        "key sungguhan muncul di samping header -> ID berubah (tanda header tak menutupinya)"
    fc = _embedded(a[:TRUNCATED])
    assert fc.get("no_mark") and "tak terbaca" in fc["detail"], "PEM tak utuh: tak boleh ditandai dicek aman"
    # audit keamanan: munculnya key terpotong / header saja WAJIB mengubah ID (tanda lama tak menutupinya)
    aws, hdr = _aws(), _begin()
    narrow = _pem(width=NARROW)
    states = [aws, f"{aws}\n{a[:TRUNCATED]}", f"{aws}\n{hdr}", hdr, f"{hdr}\n{a[:TRUNCATED]}", f"{hdr}\n{narrow}"]
    assert len({_embedded(t)["id"] for t in states}) == len(states), "tiap keadaan PEM (tak ada / terpotong / header saja) = ID beda"


def _check_pem_finding_ids() -> None:
    """ID temuan ikut isi key; ID lama (rumus header) tercatat untuk pemetaan riwayat."""
    a, b = _pem(), _pem()
    fa, fb = _embedded(f"x\n{a}\n"), _embedded(f"x\n{b}\n")
    assert fa["id"] != fb["id"], "ganti key PEM -> ID temuan baru"
    assert fa["legacy_id"] == fb["legacy_id"] == history.stable_id(
        "F", fa["category"], fa["location"], fa["title"], _old_embedded_content(f"x\n{a}\n")), "ID lama = rumus lama"
    assert "no_mark" not in fa, "PEM utuh boleh ditandai"


def _check_embedded_limits() -> None:
    """Key ke-(PER_TYPE+2) ikut ID; detail memuat PER_TYPE baris + jumlah sisanya."""
    total = PER_TYPE + 2
    keys = sorted(_aws() for _ in range(total))
    base = " ".join(keys[:-1])
    short, full = _embedded(base), _embedded(" ".join(keys))
    assert short["id"] != full["id"], "key terakhir ikut ID (dulu terpotong di 5)"
    assert full["evidence"].startswith(f"{total} secret") and f"dan {total - PER_TYPE} lainnya" in full["detail"], \
        "tampil 5, sisanya dijumlah"
    assert full["detail"].count("AWS access key #") == PER_TYPE, "paling banyak 5 per jenis ditampilkan"
    assert full["legacy_id"] == history.stable_id("F", full["category"], full["location"], full["title"],
                                                  _old_embedded_content(" ".join(keys))), "ID lama = rumus lama"
    assert "legacy_id" not in _embedded(" ".join(keys[:PER_TYPE])), "rumus lama = baru (<= 5 key, tanpa PEM)"


def _check_key_limits() -> None:
    """Key Google & Supabase: semua ikut ID, tampilan dipotong, ID lama = MAX key pertama."""
    aiza = sorted("AIza" + _rand(_ALNUM, AIZA_TAIL) for _ in range(MAX_AIZA + 1))
    few, many = Findings(), Findings()
    rules_dart.dart_google_key_finding({}, facts._facts_from_text(" ".join(aiza[:MAX_AIZA])), few)
    rules_dart.dart_google_key_finding({}, facts._facts_from_text(" ".join(aiza)), many)
    assert few.items[0]["id"] != many.items[0]["id"] and "dan 1 lainnya" in many.items[0]["detail"], "key AIza terakhir"
    assert many.items[0]["legacy_id"] == few.items[0]["id"], "ID lama key AIza = 5 key pertama"
    dex = Findings()
    rules_dex.google_key_in_code_finding({}, facts._facts_from_text(" ".join(aiza)), dex)
    assert "dan 1 lainnya" in dex.items[0]["detail"] and dex.items[0].get("legacy_id"), "DEX: sama"
    sb = sorted("sb_secret_" + _rand(_ALNUM, SB_TAIL) for _ in range(PER_TYPE + 1))
    few, many = Findings(), Findings()
    rf_few, rf_many = facts._facts_from_text(" ".join(sb[:PER_TYPE])), facts._facts_from_text(" ".join(sb))
    rules_dart._backend_key_findings(rf_few["backend_keys"], rules_dart.SRC_DART, few, legacy=rf_few["legacy_contents"])
    rules_dart._backend_key_findings(rf_many["backend_keys"], rules_dart.SRC_DART, many, legacy=rf_many["legacy_contents"])
    assert many.items[0]["evidence"] == f"{len(sb)} key admin" and many.items[0]["id"] != few.items[0]["id"], "key admin"
    assert many.items[0]["legacy_id"] == few.items[0]["id"] and "dan 1 lainnya" in many.items[0]["detail"], "ID lama key admin"


def _remember(app: str, items: list[dict]) -> dict:
    """Catat scan lewat jalur yang sama dengan scan sungguhan (cli.remember)."""
    import cli
    return cli.remember("apk", {"summary": {"score": SCORE}}, items, (app, app), "/r")


def _check_legacy_history() -> None:
    """Upgrade: ID lama dipetakan ke ID baru (bukan beres + baru), tanda dicek aman TIDAK ikut."""
    import cli
    assert "legacy_id" not in cli.to_json({"findings": [{"id": "F-1", "legacy_id": "F-0"}]}), "legacy_id tak ke JSON"
    old = {"id": "F-aaaaaa", "severity": "critical", "title": "Secret tertanam", "location": "libapp.so"}
    new = {**old, "id": "F-bbbbbb", "legacy_id": "F-aaaaaa"}
    other = {"id": "F-cccccc", "severity": "low", "title": "Lain", "location": "AndroidManifest"}
    with history.temp_history_dir() as d:
        _remember("com.l", [old, other])
        history.mark("F-aaaaaa", "key uji, sudah dicek", "com.l")
        diff = _remember("com.l", [new, other])
        assert not diff["new"] and not diff["fixed"] and sorted(diff["still"]) == ["F-bbbbbb", "F-cccccc"], diff
        folder = next(p for p in Path(d).iterdir() if p.is_dir())
        last = json.loads((folder / "apk" / "last.json").read_text())
        prev = json.loads((folder / "apk" / "prev.json").read_text())
        assert "legacy_id" not in json.dumps(last), "legacy_id tak disimpan di riwayat"
        assert "F-aaaaaa" not in json.dumps(last) and "F-aaaaaa" not in json.dumps(prev), "ID lama tak tampil beres"
        items = history.checklist(last, history._checked(folder / history.CHECKED_FILE) or {}, prev)
        state = {x["id"]: (x["state"], x["new"]) for x in items}
        assert state["F-bbbbbb"] == ("belum", False), "tanda dicek aman tidak ikut, tapi juga bukan (baru)"
        again = _remember("com.l", [new, other])
        assert not again["new"] and not again["fixed"], again


def _check_legacy_guards() -> None:
    """ID baru sudah ada di riwayat: tak ada pemetaan; temuan no_mark tak bisa ditandai dicek aman."""
    old = {"id": "F-aaaaaa", "severity": "critical", "title": "Secret tertanam", "location": "libapp.so"}
    new = {**old, "id": "F-bbbbbb", "legacy_id": "F-aaaaaa"}
    with history.temp_history_dir():
        # ID lama tetap beres bila memang hilang
        _remember("com.m", [old, {k: v for k, v in new.items() if k != "legacy_id"}])
        diff = _remember("com.m", [new])
        assert [f["id"] for f in diff["fixed"]] == ["F-aaaaaa"], diff
    with history.temp_history_dir():
        _remember("com.n", [{**new, "no_mark": True}])
        try:
            history.mark("F-bbbbbb", "aman", "com.n")
        except ValueError as e:
            assert "tak terbaca utuh" in str(e)
        else:
            raise AssertionError("PEM tak utuh tak boleh ditandai dicek aman")
        assert "F-bbbbbb kembali belum dicek" in history.mark("F-bbbbbb", None, "com.n"), "batal tanda tetap boleh"
        _remember("com.n", [new])   # scan berikutnya tanpa no_mark: tanda di riwayat lama tak mengunci selamanya
        assert "ditandai dicek aman" in history.mark("F-bbbbbb", "aman", "com.n"), "no_mark ikut scan terakhir"


def _merged(*texts: str) -> list[dict]:
    """Laporan gabungan dari temuan secret tertanam (satu APK, tanpa temuan repo)."""
    return merge.merge({"findings": [_embedded(t) for t in texts]}, {})["merged"]


def _check_merged_ids() -> None:
    """FEI-161: M-ID secret tertanam APK, key admin Supabase, dan key Google ikut nilainya; temuan biasa tidak berubah."""
    a, b = _aws(), _aws()
    one, two = _merged(a)[0], _merged(b)[0]
    assert one["id"] != two["id"], "secret APK diganti -> M-ID baru (dulu sama: tanda lama terbawa)"
    assert _merged(a)[0]["id"] == one["id"], "nilai sama -> M-ID sama"
    assert one["legacy_id"] == two["legacy_id"] == history.stable_id("M", one["category"], one["location"], one["title"]), \
        "ID lama = rumus lama, bukan F-ID"
    for prefix, tail, rule in (("sb_secret_", SB_TAIL, _supabase), ("AIza", AIZA_TAIL, _google)):
        ids = {merge.merge({"findings": rule(prefix + _rand(_ALNUM, tail))}, {})["merged"][0]["id"] for _ in range(2)}
        assert len(ids) == 2, f"{prefix}: M-ID ikut nilai"
    plain = {"id": "F-abcdef", "severity": "low", "category": "MSTG-CODE-1", "title": "Biasa", "location": "m"}
    m = merge.merge({"findings": [plain]}, {})["merged"][0]
    assert m["id"] == history.stable_id("M", "MSTG-CODE-1", "m", "Biasa") and "legacy_id" not in m, "temuan biasa: tetap"
    gl = {**plain, "source": "gitleaks", "cwe": "CWE-798", "id_by_value": True}
    assert "legacy_id" not in merge.merge({"findings": [gl]}, {})["merged"][0], "secret gitleaks: M-ID sudah ikut nilai"
    import cli
    assert not re.search("id_by_value|legacy_id", cli.to_json(_merged(a))), "penanda dalam program tak ke JSON"


def _supabase(key: str) -> list[dict]:
    F, rf = Findings(), facts._facts_from_text(key)
    rules_dart._backend_key_findings(rf["backend_keys"], rules_dart.SRC_DART, F, legacy=rf["legacy_contents"])
    return F.items


def _google(key: str) -> list[dict]:
    F = Findings()
    rules_dart.dart_google_key_finding({}, facts._facts_from_text(key), F)
    return F.items


def _scan_merged(items: list[dict]) -> dict:
    import cli
    return cli.remember("gabungan", {"summary": {"score": SCORE}}, items, ("com.g", "com.g"), "/r")


def _state(root: str, finding_id: str) -> str:
    """Status satu temuan di checklist gabungan (belum / dicek / beres)."""
    folder = next(p for p in Path(root).iterdir() if p.is_dir())
    last = json.loads((folder / "gabungan" / "last.json").read_text())
    rows = history.checklist(last, history._checked(folder / history.CHECKED_FILE) or {}, None)
    return next(x["state"] for x in rows if x["id"] == finding_id)


def _check_merged_upgrade() -> None:
    """Riwayat gabungan versi lama: tak ada beres/baru palsu, tanda lama tak ikut; ganti secret -> baru + beres."""
    cur, rotated = _merged(_aws()), _merged(_aws())
    now, after = cur[0]["id"], rotated[0]["id"]
    before = {k: v for k, v in cur[0].items() if k != "legacy_id"} | {"id": cur[0]["legacy_id"]}
    with history.temp_history_dir() as root:
        _scan_merged([before])
        history.mark(before["id"], "key uji, sudah dicek", "com.g")
        assert _state(root, before["id"]) == "dicek"
        up = _scan_merged(cur)
        assert (up["new"], up["fixed"], up["still"]) == ([], [], [now]), up
        assert _state(root, now) == "belum", "tanda lama tak terbawa"
        history.mark(now, "dicek ulang", "com.g")
        assert not _scan_merged(cur)["new"] and _state(root, now) == "dicek", "scan ulang: tanda tetap"
        diff = _scan_merged(rotated)
        assert ([f["id"] for f in diff["new"]], [f["id"] for f in diff["fixed"]]) == ([after], [now]), diff
        assert _state(root, after) == "belum", "secret pengganti wajib dicek lagi"


def _check_known_prefix_masked() -> None:
    aws, ghp = _aws(), "ghp_" + _rand(_ALNUM, GHP_TAIL - 1) + secrets.choice(string.digits)
    aws_letters = "AKIA" + _rand(string.ascii_uppercase, AWS_TAIL)   # ~3.6% key AWS asli tanpa angka
    sk = "sk_live_" + _rand(_ALNUM, SB_TAIL - 1) + secrets.choice(string.digits)
    for text in (f"assets/{aws}.json:1", f"lib/{ghp}/config.dart", f"{aws}.env", f"https://{aws}.example.com/x",
                 f"assets/{aws_letters}.json", f"ghp_{_rand(string.ascii_letters, GHP_TAIL)}-{sk}.json"):
        assert aws_letters not in mask_random(text) and sk not in mask_random(text), "AWS tanpa angka / kecocokan kedua"
        out = mask_random(text)
        assert aws not in out and ghp not in out, "awalan key dikenal selalu disamarkan"
    for name in ("assets/launch_background.json:3", "lib/firebase_options.dart", "res/drawable-xxhdpi/ic_launcher_foreground.png",
                 "lib/src/feature_flags_v2.dart", "https://api-staging01.venturo.pro/v1",
                 "https://a7k2m9q4z8w3b5.venturo.pro/v1", "sk_test_runner.dart", "lib/sk_test_runner_helper.dart",
                 "lib/eyJsonParserHelper.dart",
                 "android/app/src/main/res/values/strings.xml"):
        assert mask_random(name) == name, f"nama file / host biasa tetap utuh: {name}"


def _check_url_host() -> None:
    urls = facts._cleartext_urls
    assert urls("http://api.x.id?email=a@b.co") == ["http://api.x.id"], "@ di query bukan userinfo"
    assert urls("http://api.x.id#a@b.co") == ["http://api.x.id"], "@ di fragment bukan userinfo"
    assert urls("http://api.x.id/path?e=a@b.co") == ["http://api.x.id"], "@ setelah path"
    assert urls("http://u:" + _rand(_ALNUM, PIN_LEN) + "@dev.x.id/a") == ["http://dev.x.id"], "userinfo tetap: host setelah @"
    assert "api.venturo.pro" in facts._facts_from_text("https://api.venturo.pro/v1/x")["hosts"], "host .pro dikenali"


def _check_report_edges() -> None:
    """Urutan gitleaks tetap, clone dangkal disebut di bagian luar app, teks HTML di-escape, minSdk kosong."""
    import random
    import cli
    import render
    import render_source
    from rules_manifest import _write_external_finding
    spots = [("aws", "b.env"), ("aws", "a.env"), ("gh", "a.env"), ("aws", "a.env")]   # dua baris sama di a.env
    rows = [{"RuleID": r, "File": f, "StartLine": len(spots) - i % 2, "SecretHash": f"{i:0{gitleaks_run.HASH_HEX}x}"}
            for i, (r, f) in enumerate(spots)]
    want = gitleaks_run._clean(rows)
    for _ in range(SHUFFLES):
        assert gitleaks_run._clean(random.sample(rows, len(rows))) == want, "urutan gitleaks tetap antar scan"
    out = {"app_dir": "mobile", "history": [], "working_tree": [], "credential_files": []}
    shallow = {"gitleaks": {"ran": True, "history_shallow": True}, "outside_app": out}
    assert "clone dangkal" in cli.outside_app_line(shallow), "baris luar app menyebut riwayat terpotong"
    assert "clone dangkal" not in cli.outside_app_line({**shallow, "gitleaks": {"ran": True}}), "clone penuh: tanpa catatan"
    assert "clone dangkal" in render_source.outside_app_section(shallow), "HTML luar app juga"
    tag = "<b>skor</b>"
    cv = {"score": tag, "band": "<i>", "vector": "CVSS:3.1/AV:N", "basis": ""}
    assert tag not in render._cvss_line(cv) and tag not in render._cvss_line({**cv, "conditional": True}), "skor di-escape"
    view = {"code_limited": False, "score_display": 1, "score_unit": True}
    assert "<x>" not in render._exec_summary(view, {}, {"level": "<x>"}, []), "label sensitivitas di-escape"
    F = Findings()
    _write_external_finding({"min_sdk": None, "target_sdk": 33}, ["android.permission.WRITE_EXTERNAL_STORAGE"], F)
    assert F.items and F.items[0]["severity"] == "low", "minSdk kosong: tak crash, dianggap terburuk"


def run() -> None:
    with history.temp_history_dir():   # garam hash di folder sementara, bukan riwayat asli
        _check_pem_digest()
        _check_pem_odd_formats()
        _check_pem_orphan_end()
        _check_pem_partial()
        _check_pem_finding_ids()
        _check_embedded_limits()
        _check_key_limits()
        _check_merged_ids()
        _check_merged_upgrade()
        _check_known_prefix_masked()
        _check_url_host()
        _check_report_edges()
    _check_legacy_history()
    _check_legacy_guards()
    print("secret selfcheck OK (PEM dari isi, batas tampilan, ID lama dipetakan, awalan dikenal, host URL, tepi laporan)")


if __name__ == "__main__":
    run()
