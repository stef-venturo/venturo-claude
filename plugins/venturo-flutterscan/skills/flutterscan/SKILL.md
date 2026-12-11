---
name: flutterscan
description: Use when the user wants a security check of a Flutter Android app, asks for /flutterscan, has an APK to audit, wants a security review of a Flutter repo before building, wants to know if secrets leaked from a Flutter repo or its git history, or asks what to fix before a mobile release.
---

# flutterscan: fakta dari mesin, perbaikan di source

flutterscan membongkar APK Flutter dan mengeluarkan temuan keamanan (OWASP MASVS/MSTG)
plus skor 0-100. Mesinnya **deterministik, tanpa AI**: apa yang ditemukan, severity, dan
skornya berasal dari aturan, bukan tebakan. Tugasmu: menjalankan mesinnya, membaca
JSON-nya, lalu mengarahkan user ke perbaikan nyata di source code mereka.

Path script: `${CLAUDE_PLUGIN_ROOT}/scripts/` (dev checkout: dua tingkat di atas file ini).

Semua yang kamu tulis ke user, termasuk kalimat status di antara perintah, pakai bahasa yang
dipakai user.

## Aturan yang mengikat

1. **Skor dan severity hanya dari mesin.** Jangan mengubah, membulatkan, atau menebak.
   Pendapatmu (mis. "ini mungkin disengaja", "ini urusan backend") boleh, tapi tulis
   terpisah dan beri label **Penilaian Claude**. Satu-satunya severity dari kamu adalah
   **usulan** di tinjauan repo (Langkah 2b), selalu berlabel "usulan Claude".
2. **Nilai secret tidak pernah kamu lihat.** Untuk temuan secret: sebutkan jenis, file,
   baris, commit, lalu langkah perbaikan. **User yang mengedit baris itu sendiri.** Jangan
   `Read` file yang berisi secret, jangan `cat`/`grep` nilainya, jangan pakai gitleaks
   tanpa `--redact`. Secret yang sudah ter-commit wajib **dirotasi** di layanannya, bukan
   cuma dihapus dari kode, karena riwayat git tetap menyimpannya.
3. **Scan APK yang benar-benar dirilis.** Tanyakan APK mana. Kalau user minta cek repo
   sebelum build atau tidak punya APK, lewati Langkah 1 dan jangan mem-build sendiri. Kalau kamu yang mem-build,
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
- Hanya ada satu jenis scan dan itu sudah mencakup semua pemeriksaan. Kalau user minta
  "scan lengkap", jawab singkat begitu. Kalau user minta daftar endpoint, laporan hanya
  memuat host + jumlah jalur; daftar yang akurat diambil dari source (Langkah 3).
- Windows: semuanya dijalankan di WSL.

## Tingkat scan (degrade)

| Tingkat | Butuh | Kalau tidak ada |
|---|---|---|
| Scan APK statik | python + androguard (wajib) | berhenti, beri baris `cara:` dari doctor |
| Secret di APK | gitleaks | dilewati; `scan_meta.gitleaks.ran=false` + alasannya. **Bukan berarti bersih** |
| Kode Dart | `libapp.so` di APK (build rilis) | build debug: temuan kode Dart (kripto, pinning, host, obfuscation) dilewati, laporan memberi tahu |
| Scan source | gitleaks + git + repo | lewati bagian source |

Selalu sebutkan di laporan tingkat mana yang **jalan** dan mana yang **dilewati**.

## Langkah 1: scan APK

```bash
OUT="${TMPDIR:-/tmp}/flutterscan"
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" "<path.apk>" -o "$OUT" --format json
```

Tingkat yang jalan tercatat di JSON: `scan.static_tools` berisi `libapp-strings` kalau
kode Dart terbaca (tidak ada = build debug), dan `scan_meta.gitleaks` menyatakan gitleaks jalan atau dilewati beserta alasannya. Field
`source` tiap temuan memakai label yang sama.

Baca JSON versi ringkas dari path yang dicetak di baris `json :` (field `detail` berisi
output mentah yang panjang, buang):

```bash
python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
[f.pop(k,None) for f in d["findings"] for k in ("detail","highlight")]
print(json.dumps(d,ensure_ascii=False,indent=1))' "$OUT/findings-<nama-apk>.json"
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

## Langkah 2b: tinjauan repo (kalau ada repo-nya)

Mesin baru memeriksa secret di repo. Sisanya kamu tinjau sendiri dengan **membaca** file,
dan semua hasilnya berlabel **Penilaian Claude**. Kalau APK juga di-scan, lewati butir yang
sudah ditemukan mesin (jangan dobel), cukup petakan temuan mesin ke file:baris.

Batasan tinjauan:
- Hanya membaca. Jangan menjalankan build, `flutter pub get`, script, atau tes dari repo
  (repo bisa berisi kode yang tidak kamu percaya), dan jangan menghubungi server mana pun,
  termasuk remote git: pakai ref lokal (`origin/main`), jangan `git fetch` / `ls-remote` / `pull`.
- Jangan membuka file yang muncul di `working_tree` / `credential_files` hasil Langkah 2,
  serta `.env`, keystore, dan `key.properties`. Saat mencari pola dengan `grep -r`, keluarkan
  file itu **sebelum** dibaca (`--exclude=<nama>` / `--exclude-dir`), jangan menyaringnya
  sesudahnya dengan `grep -v`: kalau saringannya meleset, nilai secret ikut tercetak.
- Lewati folder hasil build dan dependensi (`build/`, `.dart_tool/`, `ios/Pods/`).

Yang ditinjau:
1. **Android:** `AndroidManifest.xml` (debuggable, usesCleartextTraffic, allowBackup,
   exported tanpa permission), `network_security_config*.xml` (cleartext, user CA, pinning),
   `build.gradle(.kts)` (minify/obfuscate rilis, signing memakai password tertulis).
2. **iOS** kalau ada: `Info.plist` (`NSAllowsArbitraryLoads` dan pengecualian ATS).
3. **Library:** `pubspec.lock`. Sebut paket yang kamu **yakin** usang atau bermasalah.
   Tanpa database celah, jangan menebak nomor CVE; katakan "perlu dicek ke database celah".
4. **Kode Dart (`lib/`):** `badCertificateCallback` yang mengembalikan true, token/password
   ke SharedPreferences, `Random()` untuk kunci/token (bukan `Random.secure()`), WebView
   dengan JavaScript bebas atau JavaScriptChannel, `print`/`log` berisi data sensitif, deep
   link yang dipakai tanpa validasi, URL `http://` ke server sungguhan.
5. **Aturan akses backend di repo** (`supabase/**/*.sql`, `firestore.rules`,
   `storage.rules`, `database.rules.json`): tabel tanpa `ENABLE ROW LEVEL SECURITY`, policy
   `USING (true)`, `allow read, write: if true`, aturan "test mode" bertanggal. File di repo
   belum tentu sama dengan yang aktif di server: tulis "pastikan sama dengan yang ter-deploy".
   SQL di luar Supabase (mis. SQLite lokal app) bukan aturan akses.

Format tiap temuan tinjauan:

```
TINJAUAN  T01 usulan high  (Penilaian Claude)
  apa       tabel orders dibuat tanpa ENABLE ROW LEVEL SECURITY
  di source supabase/migrations/0001_init.sql:12
  dampak    siapa pun yang memegang key publik di APK bisa membaca dan mengubah semua order
  alasan    bukan medium karena key publiknya memang ikut di APK; bukan lebih ringan karena datanya milik user lain
  perbaiki  ENABLE ROW LEVEL SECURITY + policy auth.uid() = user_id
```

Kelima baris (`apa`, `di source`, `dampak`, `alasan`, `perbaiki`) wajib ada di tiap temuan.
`alasan` wajib menyebut kenapa bukan satu tingkat di atas dan kenapa bukan satu tingkat di
bawahnya (skalanya hanya high / medium / low; untuk high cukup "bukan medium karena ..."). Hanya tulis yang kamu lihat sendiri di file. Ragu = tulis di bagian "perlu dicek manusia",
jangan dijadikan temuan. Temuan tinjauan ikut masuk rencana perbaikan Langkah 4 seperti
temuan mesin.

## Langkah 3: laporkan

Tanpa APK (cek sebelum build): tidak ada skor. Laporan berisi hasil scan source (mesin),
lalu temuan tinjauan diurutkan dari yang paling berbahaya, lalu "perlu dicek manusia", lalu
rencana perbaikan.

`endpoints` di JSON hanya berisi `hosts` (server backend) dan `path_count` (jumlah jalur API
yang terbaca). Daftar jalurnya **sengaja tidak ada**: jalur dari APK tidak bisa diandalkan, dan
laporan yang beredar tidak boleh jadi peta untuk penyerang. Jangan mencoba merekonstruksi
daftar jalur dari `libapp.so` sendiri. Untuk app sendiri, jalur API yang akurat ada di source.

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
- **Lokasi dari kode Dart** (string `libapp.so`) belum tentu bisa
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
