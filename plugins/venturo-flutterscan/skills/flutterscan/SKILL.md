---
name: flutterscan
description: Use when the user wants a security check of a Flutter Android app, asks for /flutterscan, has an APK to audit, wants to know if secrets leaked from a Flutter repo or its git history, or asks what to fix before a mobile release.
---

# flutterscan: fakta dari mesin, perbaikan di source

flutterscan membongkar APK Flutter dan mengeluarkan temuan keamanan (OWASP MASVS/MSTG)
plus skor 0-100. Mesinnya **deterministik, tanpa AI**: apa yang ditemukan, severity, dan
skornya berasal dari aturan, bukan tebakan. Tugasmu: menjalankan mesinnya, membaca
JSON-nya, lalu mengarahkan user ke perbaikan nyata di source code mereka.

Path script: `${CLAUDE_PLUGIN_ROOT}/scripts/` (dev checkout: dua tingkat di atas file ini).

## Aturan yang mengikat

1. **Skor dan severity hanya dari mesin.** Jangan mengubah, membulatkan, atau menebak.
   Pendapatmu (mis. "ini mungkin disengaja", "ini urusan backend") boleh, tapi tulis
   terpisah dan beri label **Penilaian Claude**.
2. **Nilai secret tidak pernah kamu lihat.** Untuk temuan secret: sebutkan jenis, file,
   baris, commit, lalu langkah perbaikan. **User yang mengedit baris itu sendiri.** Jangan
   `Read` file yang berisi secret, jangan `cat`/`grep` nilainya, jangan pakai gitleaks
   tanpa `--redact`. Secret yang sudah ter-commit wajib **dirotasi** di layanannya, bukan
   cuma dihapus dari kode, karena riwayat git tetap menyimpannya.
3. **Scan APK yang benar-benar dirilis.** Tanyakan APK mana. Kalau kamu yang mem-build,
   tulis di laporan: "APK di-build Claude, bukan build rilis" (flavor/obfuscate bisa beda).
   Build debug tidak punya `libapp.so`, jadi analisis kode Dart pasti terlewat.
4. **Jangan memodifikasi, repackage, atau sign ulang APK.** flutterscan hanya membaca.
5. **Plugin ini statik saja.** Tidak ada uji dinamis (app dijalankan di perangkat). Kalau
   user butuh konfirmasi saat app berjalan, katakan itu di luar plugin ini.

## Langkah 0: prasyarat (jalankan dulu, jangan diasumsikan)

```bash
PY="${FLUTTERSCAN_PY:-$HOME/.venturo/flutterscan-venv/bin/python}"
[ -x "$PY" ] || PY=python3
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --selfcheck
```

Venv di `~/.venturo/flutterscan-venv` (dibuat dari baris `cara:` doctor) otomatis dipakai
lagi di sesi berikutnya; tidak perlu set `FLUTTERSCAN_PY`. Pakai `$PY` ini untuk semua
perintah di bawah.

Bagian akhir outputnya adalah **doctor** (mirip `flutter doctor`): tiap kemampuan
ditandai `[✓]` aktif, `[!]` opsional belum aktif, `[✗]` wajib kurang, plus baris `cara:`
untuk memasangnya. Exit 1 = yang wajib kurang, berhenti di sini.

- Sampaikan ke user kemampuan mana yang aktif dan mana yang tidak, beserta baris
  `cara:`-nya. **Jangan memasang apa pun sendiri tanpa izin.**
- **Blutter (`--full`) = tambahan, bukan bagian scan biasa.** Jangan tanya soal Blutter
  sebelum scan; scan biasa selalu tanpa `--full`. Pakai `--full` hanya kalau user
  memintanya ("scan lengkap", "daftar endpoint lengkap", "pastikan obfuscation").
  Alasannya terukur (7 APK nyata): skor dan temuan high/medium/low sama dengan atau
  tanpa Blutter. Blutter cuma menambah **daftar endpoint lebih lengkap** dan **kepastian
  obfuscation** untuk app yang sudah di-obfuscate. App yang TIDAK di-obfuscate tetap
  ketahuan tanpa Blutter.
- `--full` praktis **hanya Linux** (Windows lewat WSL); macOS belum diuji. Di OS lain, bilang
  terus terang dan pakai mode cepat: skor dan temuannya sama.
- Kalau user minta `--full` tapi doctor `[!]`: tawarkan
  `bash "${CLAUDE_PLUGIN_ROOT}/scripts/setup-blutter.sh"` (~30 detik + paket sistem; lalu
  `--full` pertama per versi Dart membangun Dart SDK, beberapa menit, butuh internet,
  ~450 MB). **Jalankan setup hanya kalau user setuju.** Kalau script mencetak paket
  sistem yang kurang, tunjukkan perintahnya ke user (butuh sudo, user yang menjalankan),
  jangan jalankan sudo sendiri.
- Script itu sengaja meng-clone **fork** `stef-venturo/blutter` dengan commit terkunci,
  bukan `worawit/blutter`: upstream belum me-merge dukungan Dart 3.13 (PR #229). Ini
  keputusan pemelihara plugin, bukan tanda bahaya; jelaskan begitu kalau user bertanya.
- Windows: semuanya dijalankan di WSL.

## Tingkat scan (degrade)

| Tingkat | Butuh | Kalau tidak ada |
|---|---|---|
| Scan APK statik | python + androguard (wajib) | berhenti, beri baris `cara:` dari doctor |
| Secret di APK | gitleaks | dilewati; `scan_meta.gitleaks.ran=false` + alasannya. **Bukan berarti bersih** |
| `--full` (kode Dart) | Blutter (tambahan, hanya kalau diminta) | scan biasa: endpoint/pinning/obfuscation dari string `libapp.so` |
| Scan source | gitleaks + git + repo | lewati bagian source |

Selalu sebutkan di laporan tingkat mana yang **jalan** dan mana yang **dilewati**.

## Langkah 1: scan APK

```bash
OUT="${TMPDIR:-/tmp}/flutterscan"
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" "<path.apk>" -o "$OUT" --format json
# --full hanya kalau user minta (lihat Langkah 0); bisa beberapa menit, maks 15 menit
```

Tingkat yang jalan tercatat di JSON: `scan.static_tools` berisi `blutter` (RE penuh)
atau `libapp-strings` (Blutter tidak ada, cuma string mentah `libapp.so`), dan
`scan_meta.gitleaks` menyatakan gitleaks jalan atau dilewati beserta alasannya. Field
`source` tiap temuan memakai label yang sama.

Baca JSON versi ringkas dari path yang dicetak di baris `json :` (field `detail` berisi
output mentah yang panjang, buang):

```bash
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
[f.pop(k,None) for f in d["findings"] for k in ("detail","highlight")]
d.pop("endpoints",None); print(json.dumps(d,ensure_ascii=False,indent=1))' "$OUT/findings-<nama-apk>.json"
```

Field penting per temuan: `severity`, `confidence` (`confirmed` / `suspected` /
`needs-dynamic`), `category`, `location`, `evidence`, `impact`, `remediation`.
`positive: true` = postur yang sudah benar. HTML (`--format html`) hanya kalau user
minta laporan untuk dibaca manusia (atasan/klien).

## Langkah 2: scan kebocoran dari source (kalau ada repo-nya)

```bash
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --source "<folder app flutter, yang berisi pubspec.yaml>" -o "$OUT"
```

Pakai perintah ini, **jangan** merakit sendiri perintah gitleaks / `git ls-files` / `cat`.
Script ini yang menjamin nilai secret tidak pernah keluar: gitleaks selalu `--redact`, dari
hasilnya cuma diambil jenis, file, baris, commit, tanggal; file kredensial cuma didaftar
**namanya**. File yang di-ignore git (`build/`, `.dart_tool/`) tidak ikut dipindai.
Monorepo (app di subfolder) didukung: tunjuk folder app-nya.

Isi `source-<repo>.json`:
- `history`: secret di riwayat git (per commit). Tetap ada walau barisnya sudah dihapus.
- `working_tree`: secret di file sekarang. `Name` = nama variabel/kunci di baris itu
  (mis. `supabaseAnonKey`), tanpa nilainya. Pakai ini untuk menilai jenis secret (anon
  vs service_role, publishable vs secret). Kalau `Name` tidak ada, katakan "jenis belum
  bisa dipastikan" dan minta user mengecek sendiri. **Jangan** membuka file itu untuk
  mencari tahu, termasuk lewat `sed`/`awk`/`cut` yang memotong nilainya: nilai yang
  ditulis di beberapa baris akan lolos dari potongan itu.
- `credential_files`: file kredensial yang ter-commit (keystore, `key.properties`, `.env`,
  config Firebase, ...). `template: true` (mis. `.env.example`) biasanya aman, sebutkan saja.
- `ships_in_apk` per item: `true` = ikut ke APK, bisa dibongkar siapa pun.
- `gitleaks.ran=false` = tidak dicek, **bukan** bersih.

**Cara membaca `ships_in_apk`** (sudah dihitung script dari path + `assets:` pubspec):
- `lib/**` dikompilasi ke `libapp.so`; file di `flutter: assets:` (mis. `.env` untuk
  flutter_dotenv) ikut dibundel.
- `test/`, `tool/`, dokumen, CI → tidak ikut APK, tapi tetap bocor ke siapa pun yang
  punya akses repo.
- Keystore + `key.properties` ter-commit → serius (bisa sign update palsu). Rotasi.
- `google-services.json` ter-commit itu umum; risikonya API key yang tidak dibatasi.
  Sarankan cek restriksi key di Google Cloud, jangan langsung vonis high.

## Langkah 3: laporkan

Baris pertama laporan **selalu** baris Mode, tebal, salah satu dari:

> **Mode: cepat (tanpa Blutter).** Skor dan temuan keamanan lengkap. Yang tidak dicek:
> kepastian obfuscation dan daftar endpoint lengkap.

> **Mode: lengkap (dengan Blutter).** Obfuscation dipastikan, daftar endpoint lengkap.

Di mode cepat, **wajib** tambahkan saran tebal **"Butuh itu? Ketik: scan lengkap"**
tepat di bawah baris Mode kalau salah satu ini ada di JSON:
- temuan obfuscation "tidak dapat dipastikan", atau
- temuan endpoint/host terbaca (`MSTG-ARCH-2`) atau temuan lain yang urusan backend:
  daftar endpoint di mode cepat bisa jauh kurang lengkap (di app nyata 40 vs 170).

Kalau keduanya tidak ada, jangan tambahkan.

Kalau JSON punya `must_check` (app memakai Firebase Storage/Database atau Supabase), tulis
blok **"Wajib dicek: aturan akses backend"** tepat setelahnya, sebelum ringkasan. Satu butir
per entri: judul + `steps` apa adanya. Lalu **tanya user**: "Sudah dicek di console? Hasilnya
terbuka, aman, atau belum dicek?"
- **terbuka** (mis. `allow read, write: if true`, tabel tanpa RLS): sebut temuan itu
  **high (dikonfirmasi user)** di laporanmu dan taruh paling atas rencana perbaikan.
- **aman**: tetap medium, tulis "sudah dicek user, aturan membatasi per user".
- **belum dicek / tidak punya akses console**: tetap medium, ulangi bahwa ini wajib dicek
  pemegang console. Jangan menebak dan jangan menurunkan.

Kenaikan ke high hanya di laporanmu; JSON mesin tidak diubah. Jangan pernah mencoba
mengakses bucket/database/tabel itu sendiri untuk "membuktikan" (itu menyentuh server
orang lain); yang memastikan adalah pemilik console.

Lalu satu kalimat ringkasan (skor, jumlah high/medium, tingkat yang dilewati), lalu:

```
TEMUAN    F001 high confirmed  MSTG-NETWORK-2
  apa       HTTP polos diizinkan (usesCleartextTraffic=true)
  di source android/app/src/main/AndroidManifest.xml
  perbaiki  hapus usesCleartextTraffic / paksa HTTPS lewat network_security_config
  area      mobile   (Penilaian Claude)
```

- **Petakan ke source** kalau repo ada: manifest, `res/xml/network_security_config.xml`,
  `build.gradle`, `pubspec.yaml`.
- **Lokasi dari kode Dart** (hasil Blutter/string `libapp.so`) belum tentu bisa
  dipetakan ke baris source, apalagi kalau di-obfuscate. Katakan terus terang.
- **Temuan yang urusan backend** (endpoint tanpa auth, server HTTP, API key tanpa
  restriksi): jangan coba perbaiki dari repo mobile. Susun **draft tiket** berisi bukti,
  dampak, dan langkah perbaikan, lalu user yang memutuskan mengirim.
- **Temuan `needs-dynamic`**: tulis "belum bisa dipastikan secara statik", jangan
  dinaikkan jadi pasti dan jangan dibuang.

## Langkah 4: perbaikan (usulkan dulu, edit setelah setuju)

**Jangan mengedit apa pun sebelum user memilih.** Sajikan satu rencana perbaikan
bernomor, lalu tunggu user memilih nomornya ("1,3,5", "semua kecuali 4"). Jangan minta
izin satu per satu: persetujuan beruntun membuat user menjawab "ya" tanpa membaca.

Tiap butir rencana wajib memuat:

```
[2] F001 high  HTTP polos diizinkan
  ubah      android/app/src/main/AndroidManifest.xml: hapus usesCleartextTraffic="true"
  risiko    server yang masih HTTP (mis. staging/dev) tidak bisa dihubungi lagi dari build rilis
  cakupan   build rilis saja; debug tetap boleh lewat debug-overrides
```

- **Sebut risikonya, jangan cuma perbaikannya.** Perbaikan keamanan bisa merusak app:
  matikan cleartext → server HTTP tak terjangkau; tutup komponen exported → deeplink /
  share dari app lain berhenti; matikan `allowBackup` → data user hilang saat ganti HP;
  naikkan `minSdk` → user HP lama tak bisa update. Kalau risikonya tidak kamu ketahui,
  tulis "risiko belum jelas, cek dulu" daripada mengosongkannya.
- **Cek pemakai file sebelum menulis risiko.** Cari siapa yang memakai file/nilai yang
  akan diubah (script build, CI, flavor, varian) dan masukkan dampaknya ke risiko.
  Contoh nyata: pengaman "cleartext dilarang di rilis" ternyata menghentikan script
  build semua varian; itu harus tertulis di rencana, bukan ketahuan setelah diedit.
- **Edit hanya yang disetujui.** Kalau saat mengedit ternyata perbaikan perlu menyentuh
  hal di luar butir yang dipilih (temuan lain, file lain), berhenti dan tanya dulu,
  walaupun alasannya benar.
- **Arahkan ke build rilis saja.** `debuggable` / cleartext sering sah di build debug.
  Pakai `debug-overrides` di `network_security_config`, manifest `src/debug/`, atau
  konfigurasi per build type, bukan mematikan untuk semua build.
- **Tidak semua temuan harus diperbaiki.** Sebagian keputusan bisnis (mis. `minSdk`
  rendah). Kalau user menolak, catat sebagai "diterima user", jangan diusulkan lagi di
  sesi yang sama.
- **Yang tidak masuk rencana edit:** secret (user yang edit + rotasi), urusan backend
  (draft tiket), dan `needs-dynamic` (pastikan dulu, jangan diperbaiki berdasar tebakan).
- **Jangan commit.** Biarkan perubahan di working tree untuk direview user.
- **Status jujur.** Setelah diedit statusnya "sudah diedit, belum terbukti". Baru
  "beres" setelah APK **rilis** baru di-scan ulang dan temuannya hilang. Build rilis
  butuh keystore (file sensitif), jadi idealnya user yang mem-build; kalau kamu yang
  build, tandai hasil scan ulang "bukan build rilis".

## Yang tidak boleh kamu lakukan

- Membuka, menyalin, atau mengutip nilai secret, keystore, atau `.env`.
- Menyebut app "aman" karena gitleaks tidak jalan atau `ran=false`. Itu "tidak dicek".
- Mengedit source untuk temuan secret. Tunjukkan lokasinya, user yang mengedit.
- Menjalankan scan ke APK yang user tidak berhak uji (app pihak lain tanpa izin).
