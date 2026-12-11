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

Cek kondisi mesinmu, mirip `flutter doctor`:

```bash
"$FLUTTERSCAN_PY" scripts/cli.py --selfcheck
```

```
[✓] scan APK statik  (wajib)
[✓] secret di APK + scan kebocoran source/riwayat git  (opsional)
2 dari 2 kemampuan aktif.
```

Exit 1 hanya kalau yang wajib kurang.

```bash
python3 -m venv ~/.venturo/flutterscan-venv
~/.venturo/flutterscan-venv/bin/pip install "androguard==4.1.4" lxml loguru
# path ini dipakai otomatis oleh skill; set FLUTTERSCAN_PY hanya kalau venv di tempat lain
```

gitleaks dicari otomatis di `PATH`; set `FLUTTERSCAN_GITLEAKS` hanya kalau letaknya di luar PATH.

Windows: jalankan di WSL (Ubuntu), lalu ikuti langkah Linux.

Semua jalan di mana saja Python jalan (Linux, macOS, Windows lewat WSL). Kode Dart dibaca
dari string mentah `libapp.so`, jadi APK harus build Flutter **rilis**.

### Kenapa tidak ada mode "lengkap" (Blutter) lagi

Sampai 11 Des 2026 ada `--full` yang membongkar kode Dart dengan Blutter. Dicopot karena:
di 24 APK uji tidak ada satu pun temuan high/medium/low yang berubah karena Blutter, sementara
Blutter bisa memakan lebih dari 12 GB RAM di app besar, praktis hanya jalan di Linux, harus
di-compile per versi Dart, dan menjalankan fork pihak ketiga. Yang hilang hanya kepastian
"kode di-obfuscate" (sekarang "kemungkinan" / "tak dapat dipastikan"). Flag lama `--full`,
`-b`, `--force-blutter` keluar dengan pesan jelas.
Kalau dulu sempat menjalankan `setup-blutter.sh`, folder `~/.venturo/blutter-work` (sekitar
450 MB) tidak dipakai lagi dan boleh dihapus.

Laporan juga tidak lagi memuat daftar jalur API, cukup host backend dan jumlah jalurnya:
daftar jalur dari APK tidak bisa diandalkan, dan laporan yang beredar tidak boleh jadi
peta untuk penyerang.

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
  (rakit laporan), `render.py` (HTML), `source_scan.py` (scan repo). Cek mandiri:
  `"$FLUTTERSCAN_PY" scripts/cli.py --selfcheck`.

Kode di sini milik plugin sendiri. Asalnya diambil dari riset flutterscan (commit
`0837025`, 2026-12-09), lalu bagian dinamis, capture HTTPS, dan lapisan AI dibuang dan
beberapa bug diperbaiki. Perubahan
aturan statik berikutnya dilakukan di sini.
