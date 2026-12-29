---
name: mobilescan
description: Use when the user wants a security check of an Android APK or an iOS IPA (static only), asks for /mobilescan, has an APK or IPA to audit, wants a security review of a Flutter repo before building, wants to know if secrets leaked from a Flutter repo or its git history, or asks what to fix before a mobile release.
---

# mobilescan: fakta dari mesin, perbaikan di source

mobilescan memeriksa paket Android (APK) dan iOS (IPA) secara statis. Mesin menghasilkan
temuan OWASP MASVS/MSTG secara deterministik tanpa AI. Gunakan skor 0–100 dari
`summary.score`. Bila nilainya `null`, jelaskan alasan dari `summary.unscored_reason`.
Gunakan JSON dari mesin untuk mengarahkan pengguna ke perbaikan di source code.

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
   `Read` file yang berisi secret, jangan `cat`/`grep` nilainya, jangan menjalankan gitleaks
   sendiri (selalu lewat `cli.py`), dan jangan membuka folder riwayat `~/.venturo/mobilescan-history`
   (isinya dibaca lewat `history.py`; file `secret-salt` di sana tak boleh dibaca). Secret yang sudah ter-commit wajib **dirotasi** di layanannya, bukan
   cuma dihapus dari kode, karena riwayat git tetap menyimpannya.
3. **Scan APK yang benar-benar dirilis.** Tanyakan APK mana. Kalau user minta cek repo
   sebelum build atau tidak punya APK, lewati Langkah 1 dan jangan mem-build sendiri. Kalau kamu yang mem-build,
   tulis di laporan: "APK di-build Claude, bukan build rilis" (flavor/obfuscate bisa beda).
   Build debug tidak punya `libapp.so`, jadi analisis kode Dart pasti terlewat.
4. **Jangan memodifikasi, repackage, atau sign ulang APK.** mobilescan hanya membaca.
5. **Plugin ini statik saja.** Tidak ada uji dinamis (app dijalankan di perangkat). Kalau
   user butuh konfirmasi saat app berjalan, katakan itu di luar plugin ini.

## Langkah 0: prasyarat (jalankan dulu, jangan diasumsikan)

```bash
OUT="${TMPDIR:-/tmp}/mobilescan"
PY="${MOBILESCAN_PY:-$HOME/.venturo/mobilescan-venv/bin/python}"
[ -x "$PY" ] || PY=python3
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --selfcheck
```

Venv di `~/.venturo/mobilescan-venv` (dibuat dari baris `cara:` doctor) otomatis dipakai
lagi di sesi berikutnya; tidak perlu set `MOBILESCAN_PY`. Pakai `$PY` ini untuk semua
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
| Scan APK statik | python + androguard + cvss (wajib) | berhenti, beri baris `cara:` dari doctor |
| Secret di APK | gitleaks | dilewati; `scan_meta.gitleaks.ran=false` + alasannya. **Bukan berarti bersih** |
| Kode Dart | `libapp.so` di APK (build rilis) | build debug: temuan kode Dart (kripto, pinning, host, obfuscation) dilewati, tanpa skor, laporan memberi tahu |
| Kode Kotlin/Java (APK native) | `classes.dex` di APK, total maks 128 MB | DEX tak ada/terlalu besar/rusak: temuan kode native dilewati, tanpa skor, laporan memberi tahu |
| App lintas platform | (tidak didukung) | React Native, Cordova/Ionic/Capacitor, Xamarin/MAUI, Unity: kode JS/C# tak dibaca, tanpa skor; `target.cross_platform` + `summary.unscored_reason` menyebut framework dan alasannya. Sampaikan alasan itu ke user apa adanya, jangan sebut app aman |
| Kode C/C++ (NDK `.so`) | (tidak didukung) | tidak dibaca, hanya nama `.so` dicocokkan dengan lib keamanan dikenal |
| Scan source | gitleaks + git + repo | lewati bagian source |
| Scan IPA iOS | file `.ipa` + lib `cvss` (venv yang sama) | tanpa `cvss`: berhenti dengan baris `cara:`; `lief` opsional (lebih teliti) |

Selalu sebutkan di laporan tingkat mana yang **jalan** dan mana yang **dilewati**.

## Pilih jalur scan

Untuk file `.ipa`, langsung ke Langkah 1a setelah prasyarat. IPA tidak memerlukan
repo Flutter, `pubspec.yaml`, atau APK.

### Repo, APK, atau keduanya (satu laporan)

Repo hampir selalu ada; APK rilis belum tentu sudah di-build. Aturannya:
- **Repo + APK rilis tersedia** -> **satu perintah gabungan** (satu laporan, temuan yang sama
  dihitung sekali):
  `"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" "<path.apk>" --source "<folder app>" -o "$OUT"`
- **Hanya repo** -> Langkah 2 saja (tanpa skor).
- **Hanya APK** -> Langkah 1, lalu Langkah 1b mencari repo-nya.
- **APK Android native** (`target.flutter=false`) -> sama seperti di atas; `--source` menunjuk root repo
  Gradle (folder `settings.gradle(.kts)`) atau folder modul app. Pesan "lebih dari satu modul app" -> tanya
  user modul mana, lalu `--source <repo>/<modul>`. Pesan "folder Android dari repo Flutter" -> jalankan ulang
  ke root repo Flutter yang disebut; "dari app React Native / Cordova/Ionic/Capacitor" -> repo itu belum
  didukung `--source`, scan APK saja. `source.gradle.app_module=null` = repo library: hanya
  secret dan file kredensial yang dicek. Temuan kode bersumber
  `dex-strings`, lokasinya "DEX (kode Kotlin/Java)": petakan ke kelas Kotlin/Java dengan mencari string
  atau API yang disebut di bukti, karena nama kelas di APK rilis sudah diacak R8.
- **Cek repo dulu sebelum scan apa pun**: kalau folder kerja (atau induknya sampai root git) berisi
  `pubspec.yaml` dan user memberi APK, langsung jalankan perintah gabungan, jangan scan APK dulu
  lalu mengulang (APK jadi di-scan dua kali). Repo yang salah tertangkap `package_match=false` di hasil.
- Laporan terpisah hanya bila user **secara spesifik** minta salah satu ("cek repo-nya saja",
  "bongkar APK ini saja") atau memang cuma satu yang tersedia.

Mulai dari repo: kalau user menunjuk repo, cari juga APK rilisnya (user menyebutnya, atau ada
`build/app/outputs/flutter-apk/app-release.apk`). APK hasil build lokal belum tentu yang dirilis:
tanya sekali "Ini APK yang dirilis?" sebelum memakainya. Jangan mem-build sendiri.

Output gabungan `combined-<apk>.json` (deterministik, dibuat mesin):
- `merged`: satu daftar temuan, urut severity. `id` = ID gabungan `M-...` (ID asal di `origin_id`).
  `origin` = `keduanya` / `apk` / `source`;
  `fix_in` = file yang diperbaiki (termasuk placeholder gradle dan `signingConfigs`);
  `source_severity` muncul bila source menilai beda (severity resmi tetap dari APK).
  Temuan `kind: secret` dan `kind: library` berasal dari source.
- `summary.score` = skor APK (yang dirilis). `summary.by_origin` = jumlah per asal.
- `uncertain[].apk_value` = nilai placeholder/SDK source yang sudah dijawab dari APK.
- `package_match=false` = paket APK beda dengan `applicationId` repo: tanya user sebelum lanjut.
- `version.status`: apakah repo = versi APK (git tag versi APK dulu, lalu `version:` pubspec).
  Selain `sama`, sampaikan `version.note` di awal laporan: temuan `apk`/`source` bisa beda karena
  versinya beda, bukan karena salah satu scanner keliru. Jangan menyimpulkan sendiri versi mana yang benar.
- `good` = postur baik dari APK. `apk` / `source` = laporan mentah masing-masing (rincian).
Laporkan dari `merged`; jangan menggabung ulang sendiri.

## Langkah 1: scan APK

```bash
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" "<path.apk>" -o "$OUT" --format json
```

Tingkat yang jalan tercatat di JSON: `scan.static_tools` berisi `libapp-strings` kalau
kode Dart terbaca (tidak ada = build debug), dan `scan_meta.gitleaks` menyatakan gitleaks jalan atau dilewati beserta alasannya. Field
`source` tiap temuan memakai label yang sama.

Baca JSON versi ringkas dari path yang dicetak di baris `json :`. Buang `detail` dan `highlight`
(rincian panjang untuk laporan HTML). Pakai perintah yang sama untuk **semua** JSON laporan
(`findings-*`, `source-*`, `combined-*`), jangan membaca file JSON itu utuh:

```bash
python3 -c 'import json,sys
def slim(x):
    if isinstance(x,dict): return {k:slim(v) for k,v in x.items() if k not in ("detail","highlight")}
    return [slim(v) for v in x] if isinstance(x,list) else x
print(json.dumps(slim(json.load(open(sys.argv[1]))),ensure_ascii=False,indent=1))' "$OUT/findings-<nama-apk>.json"
```

Field penting per temuan: `severity`, `confidence` (`confirmed` / `suspected` /
`needs-dynamic`), `category`, `location`, `evidence`, `impact`, `remediation`.
`positive: true` = postur yang sudah benar. HTML/PDF hanya kalau user memintanya (lihat
akhir Langkah 3).

## Langkah 1a: scan IPA iOS (kalau yang diberi `.ipa`)

Gunakan jalur ini untuk semua paket aplikasi iOS.
Jalankan scan langsung pada file IPA tanpa `--source`.

```bash
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" "<path.ipa>" -o "$OUT" --format json
```

Untuk IPA, exit `2` berarti input tidak valid atau scan gagal (misalnya memori atau disk habis).
Dengan `--fail-under N`, exit `1` jika skor di bawah N, termasuk saat cakupan terbatas.
Jika skor memenuhi ambang tetapi cakupan kode iOS terbatas, exit `3`. App tanpa skor
(`summary.unscored_reason` terisi) juga exit `3`.
Laporan tetap tersedia untuk exit `1` dan `3`. Tanpa ambang, scan yang selesai menghasilkan
exit `0` meskipun cakupan terbatas. Periksa `scan_meta.code_limited` dan alasan di laporan.

Hasilnya laporan **format yang sama** (findings, severity, skor, HTML) dengan scan APK, jadi
baca dan laporkan dengan cara yang sama (Langkah 3). Yang perlu kamu sampaikan jujur:
- Gunakan label **iOS (IPA)** dan skor dari `summary`. Baca `target.technologies`
  bila tersedia. Laporkan komponen beserta buktinya tanpa menebak bahasa utama.
  Satu IPA bisa memuat beberapa teknologi. Sebutkan batas pemeriksaan untuk
  komponen di `scan_meta.detection_only`. Jika `scan_meta.dart.applicable=false`,
  lewati pembahasan Dart.
- Jika `scan_meta.plist_warnings` tersedia, sampaikan pesan tentang entri
  `CFBundleURLTypes` atau `CFBundleURLSchemes` yang dilewati. Entri valid tetap
  diperiksa. Jangan menyimpulkan aplikasi bebas URL scheme dari hasil yang parsial.
- Perlakukan host sebagai kandidat, sensitivitas sebagai perkiraan, dan referensi
  Keychain sebagai indikasi. Akses data dan perlindungan aktual perlu diverifikasi.
- Bila `scan_meta.code_limited=true`, sebutkan alasannya dari `macho` atau `dart`
  bersama skor. Temuan kosong tidak membuktikan kode yang dilewati aman.
  Bedakan enkripsi framework pihak ketiga dari enkripsi kode utama.
- Jelaskan bahwa pemeriksaan mencakup paket iOS secara statis. Source Swift/Objective-C,
  perilaku runtime, dan logika khusus framework lain belum dinilai.
- Temuan dengan dasar CVSS memakai v4.0. Catatan informasional seperti simbol native dan
  referensi HTTP tanpa bukti izin ATS tidak diberi skor CVSS. Jika ada kotak **Wajib dicek**,
  jelaskan bahwa status aturan akses Firebase perlu diperiksa di konsol.
- IPA asli sudah diuji di macOS. Parser Mach-O bawaan tetap dipakai bila `lief` tak ada.
  Jika entitlements tidak terbaca, sampaikan bahwa status `get-task-allow` belum diketahui.
- Field `confidence`: `confirmed` untuk fakta Info.plist/entitlements/berkas terkemas, `suspected`
  untuk temuan berbasis string/simbol.

## Langkah 1b: cari source-nya (wajib, walau user cuma minta bongkar APK)

Kebocoran secret di repo bisa critical dan tidak terlihat dari APK, jadi setelah scan APK
**selalu** cari repo app itu:
1. User menyebut folder repo? Pakai itu.
2. Kalau tidak, cek folder kerja dan folder induknya (sampai root git) untuk `pubspec.yaml`, atau untuk
   app native `settings.gradle(.kts)`. Cocokkan `applicationId` di `android/app/build.gradle(.kts)` (Flutter)
   atau di `build.gradle(.kts)` modul app (native) dengan `target.package` di JSON APK; paket APK boleh
   berakhiran `applicationIdSuffix`. Ambil nilainya saja, jangan mencetak baris gradle utuh (gradle bisa
   berisi password): `grep -ohE "applicationId(Suffix)?[[:space:]=]*[\"'][A-Za-z0-9_.]+[\"']" <file gradle>`.
   - Cocok: jalankan **perintah gabungan** (APK + `--source`) tanpa bertanya. Repo yang baru ketemu
     setelah scan APK (di luar folder kerja) memang perlu menjalankan ulang sebagai perintah gabungan.
   - Ketemu tapi beda / `applicationId` berupa variabel: tanya "Ini repo app tersebut?" (mesin sendiri
     membaca variabel dari `gradle.properties` / `val` gradle; `package_match` di laporan gabungan jadi acuan).
3. Tidak ketemu: tanya **sekali**: "Ada source code app ini? Tunjuk foldernya; secret di
   repo dan riwayat git wajib dicek." Kalau user bilang tidak ada, tulis di laporan
   "source tidak dicek".

Begitu repo ketemu, scan source dijalankan **lengkap, termasuk gitleaks riwayat git**. Jangan
melewatinya karena repo besar atau lambat: beberapa menit itu kewajiban, lebih murah daripada
secret bocor yang terlewat. Beri tahu user bahwa scan sedang berjalan dan bisa makan waktu.

## Langkah 2: scan kebocoran dari source (kalau ada repo-nya)

```bash
"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --source "<folder app flutter, yang berisi pubspec.yaml>" -o "$OUT"
```

Pakai perintah ini, **jangan** merakit sendiri perintah gitleaks / `git ls-files` / `cat`.
Script ini yang menjamin nilai secret tidak pernah keluar: gitleaks dijalankan dengan template
laporan milik plugin yang hanya menulis jenis, file, baris, commit, tanggal, dan hash bergaram nilai
secret (dihitung di dalam gitleaks; nilai aslinya tidak pernah ditulis). Butuh gitleaks 8.21.3 atau
lebih baru; versi lebih lama tidak dijalankan sama sekali (`gitleaks.ran=false`, alasannya "terlalu
lama"), jadi sampaikan ke user untuk memperbarui gitleaks, bukan "tidak ada secret". File kredensial cuma didaftar
**namanya**. File yang di-ignore git (`build/`, `.dart_tool/`) tidak ikut dipindai, KECUALI file yang
ikut dibundel ke APK sebagai asset (mis. `.env` untuk flutter_dotenv yang di-gitignore): itu tetap
dipindai dan ditandai `gitignored: true`. Sampaikan ke user bahwa di-gitignore tidak membuatnya aman,
karena file itu tetap ada di APK.
Monorepo (app di subfolder) didukung: tunjuk folder app-nya.

Isi `source-<repo>.json`:
- `history`: secret di riwayat git (per commit). Tetap ada walau barisnya sudah dihapus.
- `working_tree`: secret di file sekarang: jenis aturan, file, baris. Isi baris tidak pernah
  dibaca (juga nama variabelnya), jadi jenis pastinya (anon vs service_role, publishable vs
  secret) katakan "belum bisa dipastikan" dan minta user mengecek sendiri. **Jangan** membuka
  file itu untuk mencari tahu, termasuk lewat `sed`/`awk`/`cut` yang memotong nilainya: nilai
  yang ditulis di beberapa baris akan lolos dari potongan itu.
- `credential_files`: file kredensial yang ter-commit (keystore, `key.properties`, `.env`,
  config Firebase, ...). `template: true` (mis. `.env.example`) biasanya aman, sebutkan saja.
- `ships_in_apk` per item: `true` = ikut ke APK, bisa dibongkar siapa pun.
- `severity` + `cvss` per item secret: dihitung mesin dari jenis aturan gitleaks + `ships_in_apk`
  saja (nilai secret tidak pernah dibaca). Prefiks khas (AWS/GitHub/Stripe/private key) yang
  ikut APK = critical; yang hanya di repo/riwayat = high (terbaca pemegang akses repo); jenis
  generik = medium. Sebut severity ini apa adanya.
- `gitleaks.ran=false` = tidak dicek, **bukan** bersih. Alasan `dinonaktifkan (--no-gitleaks)`
  = user sendiri yang mematikannya (mis. supaya cepat di repo besar).
- `outside_app` (hanya bila app di subfolder repo): secret dan file kredensial yang file-nya di
  luar folder app (mis. `server/`, `web/`). Tidak masuk `history`/`working_tree`/`credential_files`
  di atas, tidak ikut APK, dan tidak dihitung di temuan app. Sebut terpisah sebagai "di luar app":
  tetap perlu dirotasi karena terbaca siapa pun yang punya akses repo.
- `gitleaks.history_unread` ada (`ran=false`) = riwayat git tidak terbaca utuh: isi `history` bisa kurang atau salah
  lokasi, `working_tree` tetap hasil scan penuh.
  Sampaikan alasannya (`reason`: git terlalu lama, atau git gagal / memberi peringatan saat membaca riwayat), jangan menyimpulkan riwayatnya bersih,
  lalu sarankan scan ulang setelah dibetulkan.
- `gitleaks.not_scanned` (juga `scan_meta.gitleaks.not_scanned` di APK/IPA) = jenis file yang tidak bisa
  dibaca gitleaks. "0 secret" hanya berlaku untuk sisanya: sebut batas ini saat melaporkan hasil secret.
- `gitleaks.submodules_skipped` / `gitleaks.history_shallow` ada = isi submodule tersebut / riwayat git
  lama (clone dangkal) **tidak dipindai**. Sebutkan ke user; jangan menyimpulkan bersih untuk bagian itu.
- `gitleaks.history_blind` ada = aturan atribut git (`-diff`, `binary`, driver diff) membuat isi file
  itu tak terbaca di riwayat git. Sebut ke user bahwa riwayat git **tidak dipindai penuh** untuk
  pola file tersebut; jangan menyimpulkan riwayatnya bersih.
- `gitleaks.repo_ignore_file` ada = repo punya `.gitleaksignore`; secret yang tercantum di situ tidak
  dilaporkan dari riwayat git. Sebutkan ini ke user (file sekarang tetap dipindai tanpa file itu).
- `config`: konfigurasi Android dari source (manifest, network_security_config, gradle),
  dinilai dengan aturan + CVSS yang **sama** dengan scan APK. `findings[].location` = file
  yang diperbaiki. `uncertain` = nilai yang baru ditentukan saat build (placeholder `${...}`)
  atau tak terbaca (minSdk/targetSdk berupa ekspresi): sebut sebagai "perlu dicek di APK rilis",
  jangan dianggap aman. `sdk.*_source` menjelaskan asal angka SDK; kalau dari "Flutter SDK di
  PATH", sebut bahwa angkanya bisa beda dengan SDK yang dipakai build rilis.
  `found=false` = manifest tidak ada, **bukan** bersih. Komponen/izin dari plugin baru
  muncul di APK (manifest merger), jadi scan APK tetap perlu.
  Kunci penanda tangan **tidak** dinilai dari gradle (signingConfig debug di gradle sering tak
  sama dengan APK rilis); itu dicek mesin dari sertifikat APK.
- `libraries`: library dengan celah dikenal (database OSV, offline): `pubspec.lock` (Flutter) atau
  library Gradle (native, `ecosystem: "Maven"`).
  Tiap temuan: paket, versi, id advisory + `url`, severity + `cvss` resmi advisory, versi
  `fixed`. Perbaikannya: naikkan paket ke versi `fixed` (sebut kalau itu major version baru).
  - `ran=false` + `needs_download=true`: database belum ada. **Tanya user dulu**: "Boleh unduh
    database celah library dari OSV (Pub sekitar 25 KB dan Maven sekitar 10 MB,
    osv-vulnerabilities.storage.googleapis.com)?"
    Kalau setuju: `"$PY" "${CLAUDE_PLUGIN_ROOT}/scripts/cli.py" --update-osv`, lalu ulangi
    Langkah 2. Kalau menolak atau gagal: tulis "library tidak dicek", **bukan** aman.
  - `warning` (database lebih dari 30 hari): sebutkan, dan tawarkan unduh ulang dengan izin yang sama.
  - `unparsed_versions`: paket yang versinya tak bisa dibandingkan, jadi **tidak dicek**. Sebutkan namanya.
  - Repo Gradle: `coverage="direct"` = tanpa `gradle.lockfile`, hanya library yang ditulis langsung yang
    dicek; **wajib** disebut, "0 celah" bukan berarti aman. `coverage="lockfile"` = library turunan ikut.
    `uncertain` = library yang versinya tak pasti (BOM, variabel, rentang), tidak dicek; sebut jumlahnya.
    Tiap temuan punya `scope` (`apk`, `unknown` = pemakaian tak terlihat, dinilai seperti apk, `dev` = tes /
    build debug, `build` = alat build) dan `location` (file tempat versi ditulis, yang diubah saat perbaikan).
    Severity selalu resmi advisory. `dev` / `build` diberi `scope_note`: `dev` ikut APK debug bila APK itu
    dibagikan ke tester / klien; `build` mengancam mesin build / CI (bisa menyisipkan kode ke APK atau mencuri
    kunci rilis). Sampaikan keterangan itu, jangan menyebutnya "tidak berbahaya".
    `uncertain` dengan alasan "baris dependensi tidak dikenali" = baris di build file yang tidak terbaca; sebutkan
    agar user mengecek library itu manual.

**Cara membaca `ships_in_apk`** (sudah dihitung script dari path + `assets:` pubspec):
- `lib/**` dikompilasi ke `libapp.so`; file di `flutter: assets:` (mis. `.env` untuk
  flutter_dotenv) ikut dibundel.
- `test/`, `tool/`, dokumen, CI → tidak ikut APK, tapi tetap bocor ke siapa pun yang
  punya akses repo.
- Keystore + `key.properties` ter-commit → serius (bisa sign update palsu). Rotasi.
- `google-services.json` ter-commit itu umum; risikonya API key yang tidak dibatasi.
  Sarankan cek restriksi key di Google Cloud, jangan langsung vonis high.

## Langkah 2b: tinjauan repo (kalau ada repo-nya)

Mesin sudah memeriksa secret dan konfigurasi Android (`config`) di repo. Sisanya kamu tinjau sendiri
**hanya lewat pencarian pola**, dan semua hasilnya berlabel **Penilaian Claude**. Kalau APK juga di-scan,
lewati butir yang sudah ditemukan mesin (jangan dobel), cukup petakan temuan mesin ke file:baris.

Aturan keras: **jangan pernah membuka atau mencetak isi file repo** (`Read`, `cat`, `sed`, `head`,
`grep` tanpa `-o`/`-c`/`-l`, `grep -A/-B/-C`). Secret yang tak dikenali gitleaks bisa ada di file mana
pun, dan apa yang kamu baca ikut terkirim. Yang boleh hanya perintah di bawah, yang keluarannya nama
file, nomor baris, dan teks pola itu sendiri (`grep -rnoE` / `-c` / `-l`). Jangan memperpanjang pola
sampai mencakup nilai (mis. `token=.*`). Kalau butuh lebih dari itu untuk memastikan, tulis temuan
sebagai "perlu dicek user di file:baris", jangan membuka filenya.

Batasan lain:
- Jangan menjalankan build, `flutter pub get`, script, atau tes dari repo (repo bisa berisi kode yang
  tidak kamu percaya), dan jangan menghubungi server mana pun, termasuk remote git: pakai ref lokal
  (`origin/main`), jangan `git fetch` / `ls-remote` / `pull`.
- Selalu keluarkan folder hasil build dan dependensi: `--exclude-dir=build --exclude-dir=.dart_tool
  --exclude-dir=Pods`.

Yang ditinjau (perintah dijalankan dari folder app):
1. **Android:** manifest dan NSC sudah dinilai mesin (`config`), jangan diulang.
   `grep -noE "isMinifyEnabled|minifyEnabled|shrinkResources|obfuscate" android/app/build.gradle*`
   (nama setting saja) dan
   `grep -cE "(storePassword|keyPassword)[[:space:]]*[=(]?[[:space:]]*[\"']" android/app/build.gradle*`
   (jumlah baris; lebih dari 0 = password ditulis langsung di gradle, sebut sebagai temuan
   tanpa menampilkan nilainya).
2. **iOS** kalau ada: `grep -c "NSAllowsArbitraryLoads" ios/Runner/Info.plist` dan
   `grep -c "NSExceptionDomains" ios/Runner/Info.plist` (ada atau tidak; detailnya di scan IPA).
3. **Library:** celah dikenal sudah dicek mesin (`libraries`), jangan menebak nomor CVE
   sendiri. Kamu boleh menyebut paket yang **jelas** tak terawat (mis. discontinued di pub.dev)
   sebagai catatan, bukan temuan (nama paket dari `libraries` atau `grep -oE "^  [a-z0-9_]+:" pubspec.yaml`).
4. **Kode Dart:** `grep -rnoE "<pola>" lib/` dengan pola:
   `badCertificateCallback`, `SharedPreferences`, `Random\(\)`, `Random\.secure`,
   `JavaScriptMode\.unrestricted|addJavaScriptChannel`, `print\(|debugPrint\(|log\(`,
   `getInitialLink|uriLinkStream|onGenerateRoute`, dan `http://[A-Za-z0-9.-]+` (host saja).
   Dari nama file + baris + pola, nilai kemungkinannya (mis. `badCertificateCallback` ada = perlu
   dicek apakah mengembalikan true). Karena isinya tidak kamu baca, tulis sebagai "perlu dicek di
   file:baris", bukan vonis.
5. **Aturan akses backend di repo** (`supabase/**/*.sql`, `firestore.rules`, `storage.rules`,
   `database.rules.json`): `grep -rnoiE "ENABLE ROW LEVEL SECURITY|USING \(true\)|if true|request\.time < timestamp"`
   pada file itu, dan `grep -rniLE "ENABLE ROW LEVEL SECURITY" supabase/` untuk file SQL tanpa RLS.
   File di repo belum tentu sama dengan yang aktif di server: tulis "pastikan sama dengan yang
   ter-deploy". SQL di luar Supabase (mis. SQLite lokal app) bukan aturan akses.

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
bawahnya (skalanya critical / high / medium / low, sama dengan mesin; untuk critical cukup
"bukan high karena ..."). Critical hanya untuk yang bisa diserang lewat internet tanpa syarat
dan membuka seluruh data (mis. key admin, tabel tanpa RLS yang terbukti di source). Hanya tulis yang kamu lihat sendiri di file. Ragu = tulis di bagian "perlu dicek manusia",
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
  **critical (dikonfirmasi user, CVSS `cvss_if_open`)** di laporanmu dan taruh paling atas rencana perbaikan.
- **aman**: tetap medium, tulis "sudah dicek user, aturan membatasi per user".
- **belum dicek / tidak punya akses console**: tetap medium, ulangi bahwa ini wajib dicek
  pemegang console. Jangan menebak dan jangan menurunkan.

Kenaikan ke critical hanya di laporanmu; JSON mesin tidak diubah. Jangan pernah mencoba
mengakses bucket/database/tabel itu sendiri untuk "membuktikan" (itu menyentuh server
orang lain); yang memastikan adalah pemilik console.

Kalau JSON punya `previous_scan` dengan `previous` terisi, sebut perubahannya dalam satu kalimat
setelah ringkasan: berapa temuan baru (`new`), sudah beres (`fixed`), masih ada (`still`), dan
judul temuan baru yang high/critical. ID temuan tetap antar scan, jadi pakai ID itu saat merujuk.
Di laporan gabungan (`combined-*.json`), `id` tiap temuan `merged` adalah ID gabungan `M-...`; itu yang
dicatat riwayat `[APK+source]` dan yang dipakai untuk `--cek`. ID asal APK/source ada di `origin_id`.
ID temuan secret mengikuti nilai secret-nya (lewat hash), bukan nomor baris: baris bergeser tidak mengubah
ID, tapi secret yang dirotasi atau diganti (mis. key dev jadi key prod dengan nama sama) muncul sebagai
temuan baru dan tanda dicek aman lama tidak ikut (juga untuk ID `M-...` key/secret yang tertanam di kode APK). ID berakhiran `-2`, `-3` = temuan kembar yang hanya
dibedakan urutan (mis. di APK, nilai secret sama persis dua kali di satu file); tidak bisa ditandai dicek
aman. Di scan source, nilai sama di satu file (dan di commit mana pun) digabung jadi satu temuan.
Temuan dengan `no_mark: true` (key PEM yang isinya tak terbaca utuh di biner) juga tidak bisa ditandai
dicek aman. Daftar key di `detail` paling banyak 5 per jenis dan 10 total (sisanya "... dan N lainnya");
jumlah di `evidence` dan ID temuan memakai semua key.
`previous` kosong = scan pertama untuk app ini di laptop ini; jangan menyebutnya "tidak berubah".
ID secret memakai garam per laptop: laporan dari laptop lain punya ID berbeda untuk secret yang sama, jadi jangan
mencocokkan ID antarlaptop (pakai lokasi file + commit), dan tanda dicek aman dari laptop lain tidak berlaku di sini.
Scanner tidak tahu secret sudah dirotasi: secret yang sudah dihapus tetap muncul "masih di riwayat git" dan tidak
pernah beres. Jangan menyebutnya aman hanya karena sudah dihapus dari file.
Kalau user bilang sebuah temuan sudah dicek dan aman (mis. izin kamera memang dibutuhkan), tandai dengan
`python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" --cek <ID> --app <app yang dibahas> "<alasan dari user>"`. Hanya atas kata user,
dengan alasannya; aturan lengkapnya di perintah `/mobilescan-status`. Tanda ini hanya mengubah checklist
status, bukan JSON, skor, atau laporan.

Lalu satu kalimat ringkasan (skor, jumlah critical/high/medium, tingkat yang dilewati), lalu:

Severity temuan critical/high/medium mesin berasal dari skor CVSS v4.0 di field `cvss`
(`score`, `vector`, `basis`). Sebut skornya apa adanya ("CVSS 7.6"); jangan menghitung ulang,
jangan menaikkan atau menurunkan severity mesin. `cvss.conditional=true` artinya skor itu
berlaku hanya bila aturan aksesnya terbuka (lihat `must_check`).

```
TEMUAN    F-3a9c1e high confirmed  MSTG-NETWORK-2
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

**Laporan HTML/PDF: hanya atas permintaan.** Default-nya jawab di chat saja, jangan membuat
file laporan. Tutup jawabanmu dengan satu baris tawaran, misalnya: "Mau saya buatkan laporan
HTML (bisa disimpan jadi PDF lewat Ctrl-P) dari hasil scan ini?" Kalau user setuju:
- APK + repo: ulangi perintah gabungan dengan `--format html`. Mesin membuat **tiga** file
  sekaligus, sebutkan semuanya ke user beserta peruntukannya:
  `laporan-<app>-gabungan.html` (untuk tim: satu daftar perbaikan),
  `laporan-<app>-apk.html` (aman dibagikan ke klien/pihak luar: hanya app yang dirilis, tanpa isi repo),
  `laporan-<app>-source.html` (untuk tim: secret repo/riwayat git, konfigurasi, library).
- APK saja: ulangi Langkah 1 dengan `--format html`.
- Source saja: ulangi Langkah 2 dengan `--format html`.
Laporan itu 100% hasil mesin. Penilaian Claude (tinjauan repo) tidak masuk ke file itu;
kalau user ingin ikut dilampirkan, tulis terpisah dengan label **Penilaian Claude**.

## Langkah 4: perbaikan (usulkan dulu, edit setelah setuju)

**Jangan mengedit apa pun sebelum user memilih.** Sajikan satu rencana perbaikan
bernomor, lalu tunggu user memilih nomornya ("1,3,5", "semua kecuali 4"). Jangan minta
izin satu per satu: persetujuan beruntun membuat user menjawab "ya" tanpa membaca.

Tiap butir rencana wajib memuat:

```
[2] F-3a9c1e high  HTTP polos diizinkan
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
