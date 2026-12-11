# venturo-flutterscan

Scan keamanan APK Flutter yang **deterministik, tanpa AI**. Mesin menghasilkan temuan
(OWASP MASVS/MSTG) plus skor 0-100. Claude lewat skill `flutterscan` membaca JSON-nya
dan mengarahkan ke perbaikan di source code.

Plugin ini **opsional**: tidak dipasang oleh `arsenal-setup.sh`. Pasang kalau kamu
mengurus app mobile atau keamanan.

## Install

```
/plugin marketplace add venturo-id/venturo-claude
/plugin install venturo-flutterscan@venturo-tools
```

## Prasyarat bertingkat

Yang wajib cuma tingkat pertama. Tingkat lain yang tidak tersedia dilewati dan dicatat
di laporan, bukan error.

| Tingkat | Status | Butuh |
|---|---|---|
| Scan APK statik | wajib | Python 3.9+ dengan `androguard==4.1.4`, `lxml`, `loguru` |
| Secret di APK + scan source | opsional | `gitleaks` (biner) + `git` |
| `--full` (bongkar kode Dart) | tambahan, hanya kalau diminta | Blutter, lihat bagian Blutter di bawah |

Cek kondisi mesinmu, mirip `flutter doctor`:

```bash
"$FLUTTERSCAN_PY" scripts/cli.py --selfcheck
```

```
[✓] scan APK statik  (wajib)
[✓] secret di APK + scan kebocoran source/riwayat git  (opsional)
[!] --full: daftar endpoint lengkap + kepastian obfuscation  (tambahan)
    BLUTTER_WORK=/home/kamu/.venturo/blutter-work kurang: venv/bin/python, blutter/blutter.py
    cara: bash .../scripts/setup-blutter.sh  (tanpa sudo; paket sistem yang kurang dicetak perintahnya)
2 dari 3 kemampuan aktif.
```

Exit 1 hanya kalau yang wajib kurang.

```bash
python3 -m venv ~/.venturo/flutterscan-venv
~/.venturo/flutterscan-venv/bin/pip install "androguard==4.1.4" lxml loguru
# path ini dipakai otomatis oleh skill; set FLUTTERSCAN_PY hanya kalau venv di tempat lain
```

gitleaks dicari otomatis di `PATH`; set `FLUTTERSCAN_GITLEAKS` hanya kalau letaknya di luar PATH.

Windows: jalankan di WSL (Ubuntu), lalu ikuti langkah Linux.

### Blutter (tambahan, untuk `--full`)

Scan biasa tidak memakai Blutter. Diuji pada 7 APK nyata (5 app riset + 2 app lab):
skor dan temuan high/medium/low **sama** dengan atau tanpa Blutter, termasuk app yang
tidak di-obfuscate (tetap ketahuan dari string `libapp.so`). Blutter hanya menambah dua
hal: **daftar endpoint lebih lengkap** (di 5 dari 7 app, sampai 4x lipat; berguna untuk
audit backend) dan **kepastian obfuscation** (tanpa Blutter, app yang sudah di-obfuscate
cuma "tidak dapat dipastikan"). Pakai kalau butuh dua hal itu. Hanya berlaku untuk APK
Flutter **rilis** (ada `libapp.so`).

Pasang dengan satu perintah (tanpa sudo, aman diulang):

```bash
bash scripts/setup-blutter.sh
```

Script ini memasang semuanya di `BLUTTER_WORK` (default `~/.venturo/blutter-work`):

```
$BLUTTER_WORK/
  blutter/           kode Blutter (fork, commit dikunci)
  venv/              python venv: pyelftools, requests
  capstone-prefix/   hanya kalau capstone sistem < 5 (mis. Ubuntu 24.04), dibangun dari source
```

Paket sistem yang kurang (cmake, ninja, pkg-config, ICU, gcc >= 13, unzip) tidak dipasang
otomatis; script mencetak perintah pasangnya untuk distro kamu (apt/dnf/pacman/brew).

**Kenapa fork, bukan `worawit/blutter`.** Upstream belum me-merge dukungan Dart 3.13
(PR #229) dan perbaikan include capstone, sehingga app Flutter baru gagal dibongkar. Fork
`stef-venturo/blutter` = upstream + dua perbaikan itu, dan script mengunci ke satu commit
yang sudah diuji (`BLUTTER_REF`). Kalau upstream sudah merge, ganti `BLUTTER_REPO` dan
`BLUTTER_REF` ke upstream.

| OS | Status |
|---|---|
| Fedora | teruji dari nol |
| Ubuntu 24.04+ / Debian 13+ / WSL | jalur capstone-dari-source teruji di Fedora; distro itu sendiri belum |
| Ubuntu 22.04 | tidak bisa: gcc 11, Blutter butuh gcc >= 13 |
| macOS | belum diuji; anggap belum didukung |

**Singkatnya: mode lengkap (`--full`) praktis hanya Linux** (di Windows lewat WSL). Mode
cepat (tanpa Blutter) jalan di mana saja Python jalan, dan skor serta temuannya sama; yang
hilang cuma daftar endpoint lengkap dan kepastian obfuscation.

`--full` pertama untuk tiap versi Dart mengunduh dan membangun Dart SDK (butuh internet; di laptop pengembang ~3 menit, folder total ~450 MB).
Hasil bongkaran di-cache per hash APK, jadi APK yang sama tidak dibongkar dua kali.

## Pakai

Di Claude Code: `/flutterscan` atau minta "cek keamanan APK ini". Skill akan:

1. cek prasyarat (`--selfcheck`),
2. scan APK yang kamu tunjuk, baca JSON-nya,
3. kalau repo Flutter-nya ada, scan kebocoran secret di file dan riwayat git
   (`gitleaks --redact`, nilai secret tidak pernah dibaca Claude),
4. melaporkan temuan, memetakan ke file source, dan menyusun draft tiket untuk temuan
   yang menjadi urusan backend.

Untuk temuan secret, Claude hanya menunjukkan lokasi dan langkah perbaikan; kamu yang
mengedit baris itu dan merotasi secret-nya.

Langsung dari terminal, tanpa Claude:

```bash
"$FLUTTERSCAN_PY" scripts/cli.py app-release.apk -o ./hasil --format json
"$FLUTTERSCAN_PY" scripts/cli.py app-release.apk --fail-under 70 --quiet   # gate CI
```

## Isi plugin

- `skills/flutterscan/SKILL.md`: instruksi untuk Claude.
- `scripts/`: mesin scan **statik**. `cli.py` (pintu masuk), `facts.py` (ambil fakta dari
  APK), `rules.py` (fakta jadi temuan), `findings.py` (temuan + skor), `flutterscan.py`
  (rakit laporan), `render.py` (HTML), `list_endpoints.py`, `source_scan.py` (scan repo),
  `blutter-apk.sh`, `setup-blutter.sh`. Cek mandiri: `"$FLUTTERSCAN_PY" scripts/cli.py --selfcheck`.

Kode di sini milik plugin sendiri. Asalnya diambil dari riset flutterscan (commit
`0837025`, 2026-12-09), lalu bagian dinamis, capture HTTPS, dan lapisan AI dibuang dan
beberapa bug diperbaiki. Perubahan
aturan statik berikutnya dilakukan di sini.
