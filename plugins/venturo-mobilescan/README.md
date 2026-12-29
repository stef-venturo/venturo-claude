# venturo-mobilescan

Scan keamanan statis **Android (APK) dan iOS (IPA)** secara deterministik tanpa AI.
Laporan memuat temuan OWASP MASVS/MSTG dan skor 0–100 untuk aplikasi native maupun
Flutter. Skor tidak tersedia bila kode utama app tidak terbaca: DEX APK native atau `libapp.so` Flutter
tidak ada/terlalu besar, atau app dibuat dengan React Native, Cordova/Ionic/Capacitor, Xamarin/.NET MAUI,
atau Unity (kodenya ada di JavaScript/C#, bukan DEX). Skill `mobilescan`
membaca JSON untuk membantu pengguna menentukan perbaikan di source code.

Plugin ini **opsional**: tidak dipasang oleh `arsenal-setup.sh`. Pasang kalau kamu
mengurus app mobile atau keamanan.

## Install

```
/plugin marketplace add venturo-id/venturo-claude
/plugin install venturo-mobilescan@venturo-tools
```

## Prasyarat bertingkat

Yang wajib cuma tingkat pertama. Tingkat lain yang tidak tersedia dilewati dan dicatat
di laporan, bukan error.

| Tingkat | Status | Butuh |
|---|---|---|
| Scan APK statik | wajib | Python 3.9+ dengan `androguard==4.1.4`, `lxml`, `loguru`, `cvss==3.6` |
| Secret di APK + scan source | opsional | `gitleaks` 8.21.3+ (biner) + `git`. Versi lebih lama tidak dijalankan |
| Scan IPA iOS statik | opsional | Python 3.9+ dengan `cvss==3.6` (venv yang sama dengan scan APK; parser Mach-O bawaan). `lief>=0.15.0` opsional untuk parsing lebih teliti |

Cek kondisi mesinmu, mirip `flutter doctor`:

```bash
"$MOBILESCAN_PY" scripts/cli.py --selfcheck
```

```
[✓] scan APK statik  (wajib)
[✓] secret di APK + scan kebocoran source/riwayat git  (opsional)
[✓] scan statis iOS (IPA) — Info.plist, entitlements, Mach-O dan aset  (opsional)
3 dari 3 kemampuan aktif.
```

Exit 1 hanya kalau yang wajib kurang.

```bash
python3 -m venv ~/.venturo/mobilescan-venv
~/.venturo/mobilescan-venv/bin/pip install "androguard==4.1.4" lxml loguru "cvss==3.6"
# path ini dipakai otomatis oleh skill; set MOBILESCAN_PY hanya kalau venv di tempat lain
```

gitleaks dicari otomatis di `PATH`; set `MOBILESCAN_GITLEAKS` hanya kalau letaknya di luar PATH.

Semua jalan di mana saja Python jalan (Linux, macOS, Windows lewat WSL). Kode Dart dibaca
dari string mentah `libapp.so`, jadi APK harus build Flutter **rilis**.

Severity temuan critical/high/medium ikut pita skor **CVSS v4.0** (standar FIRST): 9,0+
critical, 7,0+ high, 4,0+ medium, di bawahnya low. Tiap temuan membawa vektor, skor, dan dasar
penilaiannya. Keyakinan (`confirmed` / `suspected` / `needs-dynamic`) dicatat terpisah, bukan
bagian dari skor CVSS. Aturan akses Firebase/Supabase tetap medium karena tak terlihat dari APK,
dengan peringatan: bila ternyata terbuka, nilainya CVSS 9,1 (critical).

**iOS (IPA)** — Gunakan `mobilescan app.ipa` untuk aplikasi iOS lintas framework. Pemeriksaan umum mencakup Info.plist (ATS, file sharing,
URL scheme), entitlements yang terbaca, Mach-O (parser bawaan atau LIEF), dan aset.
Laporan JSON dan HTML memakai rumus skor serta tingkat keparahan yang sama dengan APK.
Skor hanya mencakup pemeriksaan yang dijalankan. Analisis ini tidak menilai source
Swift/Objective-C, logika khusus setiap framework, perilaku runtime, atau sisi server.

- `summary.in_scope=true` untuk IPA yang berhasil dipindai. Pemeriksaan umum iOS
  berjalan juga saat `target.technologies` kosong. Setiap komponen yang terdeteksi
  memiliki label, bukti, dan tingkat keyakinan. Satu IPA bisa memuat beberapa komponen.
  Metadata runtime Objective-C juga dapat muncul pada aplikasi Swift.
- `target.flutter` tetap tersedia untuk kompatibilitas. Engine Flutter atau pasangan
  `App.framework/App` dan `flutter_assets` mengaktifkan pemeriksaan Dart.
  Pada IPA lain, `scan_meta.dart.applicable=false`.
- `scan_meta.detection_only` mencantumkan teknologi yang baru dikenali dari artefak
  paket, seperti React Native, Capacitor, dan Cordova. Logika JavaScript, bytecode
  Hermes, dan alur WebView belum dianalisis secara khusus.
- `scan_meta.plist_warnings` adalah daftar pesan yang muncul hanya jika ada entri
  `CFBundleURLTypes`, `CFBundleURLSchemes` atau konfigurasi ATS dengan format yang salah. Pemindaian
  tetap berjalan untuk entri valid. Bagian **Cakupan dan batasan** di HTML menampilkan
  nama field yang bermasalah tanpa nilainya. Peringatan ini tidak mengurangi skor.
  Info.plist yang hilang atau tidak dapat dibaca tetap menghasilkan exit `2`.
- Bila Mach-O utama terbaca dan tidak terenkripsi, laporan menggabungkan kandidat
  host dari biner utama dan Dart bila tersedia. Daftar host tidak memuat kredensial,
  jalur, atau parameter URL. Host SDK yang dikenal seperti Facebook dan Mixpanel
  dikecualikan dari daftar backend dan sinyal autentikasi berbasis URL.
  Referensi autentikasi, pembayaran, serta deklarasi akses
  lokasi, kontak, dan kesehatan menjadi dasar perkiraan sensitivitas. Referensi
  Keychain dicatat sebagai indikasi. Atribut penyimpanan aktual tetap perlu diperiksa.
  Informasi ini tidak menambah atau mengurangi skor.
- `endpoints.path_count` menghitung jalur API unik dari URL backend biner utama
  dan Dart, termasuk jalur relatif Dart. Jalur yang sama dihitung sekali.
  `path_source` menunjukkan sumbernya. Hanya host dan jumlah jalur yang ditampilkan.
  Alamat IP dinormalisasi. Port tidak valid, alamat loopback dan alamat tak ditentukan
  dilewati. Referensi HTTP diperiksa juga untuk IPv4 dan IPv6.
- Sensitivitas menggunakan segmen autentikasi utuh dari seluruh jalur yang diterima.
  Checklist menandai kontrol relevan sesuai sensitivitas. Pin ATS atau referensi
  API pinning Dart menunjukkan konfigurasi atau indikasi yang perlu diuji saat runtime.
  Nama kelas error saja tidak membuktikan pinning. Jika format ATS rusak, laporan
  menandai status tak pasti kecuali ada bukti pelonggaran ATS yang valid.
- `summary.rasp` bernilai null saat cakupan Dart terbatas tanpa sinyal, false
  saat pemeriksaan Dart lengkap tanpa sinyal, dan true saat ada sinyal.
  Efektivitasnya perlu diuji saat runtime. Entitlement debugging yang dinonaktifkan
  dicatat sebagai postur baik tanpa bonus skor.
- **SwiftPM (opsional, terpisah dari skor IPA)** — Jalankan
  `"$MOBILESCAN_PY" scripts/ios/swift_dependencies.py /path/Package.resolved`.
  Memerlukan OSV-Scanner v2 di PATH dan [database SwiftURL offline](https://google.github.io/osv-scanner/usage/offline-mode/)
  yang sudah disiapkan. Tidak ada unduhan otomatis. Exit 0 berarti pemeriksaan lengkap
  tanpa kecocokan, 1 berarti pemeriksaan lengkap dengan advisory, dan 2 berarti
  pemeriksaan gagal atau cakupannya tidak lengkap. Pin branch atau revisi tanpa
  versi rilis dicatat di `unchecked_pins`. Advisory yang berhasil ditemukan tetap
  muncul di JSON jika cakupan tidak lengkap.
  CocoaPods dan dependensi yang tidak tercatat di lockfile tidak tercakup.
- Untuk berkas `.env` di IPA, `rule_id` tetap `FLUTTER-ENV-FILE` pada Flutter dan
  menjadi `IOS-ENV-FILE` pada paket lain. Gunakan `id` untuk mencocokkan riwayat.
  Kedua nama aturan memakai penilaian yang sama.
- `scan_meta.code_limited=true` bila Mach-O utama terenkripsi atau gagal dibaca,
  atau bila Dart yang diperlukan pada Flutter tidak terbaca. Enkripsi framework
  pihak ketiga dilaporkan terpisah. Skor tinggi pada cakupan terbatas tidak
  memastikan keamanan kode yang dilewati.

Library dengan celah dikenal dicek terhadap database OSV yang disimpan lokal: `pubspec.lock` untuk repo
Flutter (ekosistem Pub), library Gradle untuk repo Android native (ekosistem Maven). Database diunduh
sekali (Pub sekitar 25 KB, Maven sekitar 10 MB) hanya dengan `scripts/cli.py --update-osv`; scan sendiri
tidak menghubungi jaringan. Belum diunduh = "tidak dicek", bukan aman; umur lebih dari 30 hari diberi
peringatan.

Library Gradle dibaca dari version catalog (`gradle/libs.versions.toml`), blok dependensi
`build.gradle(.kts)` semua modul Android, dan `gradle.lockfile` bila ada. Gradle tidak dijalankan, jadi
tanpa lockfile hanya library yang ditulis langsung yang dicek; library turunan (yang dibawa library lain)
tidak terlihat, dan laporan menyebutnya. Versi dari BOM, variabel yang tak terbaca, atau rentang (`1.+`)
didaftar sebagai "tak pasti" dan tidak dicek. Versi dibandingkan dengan urutan versi Maven (`-alpha` <
`-rc` < rilis < `-android`). Library dibedakan menurut pemakaiannya: ikut APK (`implementation`, `api`,
`runtimeOnly`, termasuk per flavor), hanya tes / build debug (`testImplementation`, `debugImplementation`),
dan alat build (buildscript, build-logic, `ksp`/`kapt`, `compileOnly`). Severity selalu resmi
advisory. Celah di library tes / debug diberi keterangan bahwa library itu ikut APK debug bila APK tersebut
dibagikan ke tester atau klien; celah di alat build diberi keterangan bahwa yang terancam mesin build / CI
(bisa menyisipkan kode ke APK atau mencuri kunci rilis).

Gaya lama `buildSrc` (`implementation(Deps.retrofit)` dengan konstanta `const val` di `buildSrc`), dependensi yang
ditulis di beberapa baris, `"group:nama:" + versi`, konfigurasi lama (`compile`, `testCompile`, `provided`), map
Groovy satu tingkat (`ext.deps = [okhttp: "..."]`), script yang di-apply (`apply from: 'deps.gradle'`), version
catalog lain yang didaftarkan di settings, dan modul JVM yang dipakai app lewat `project(':x')` / `projects.x` ikut
dibaca. Baris dependensi yang bentuknya tidak dikenali
tidak dibuang diam-diam: dicantumkan di laporan sebagai "tidak dicek", begitu juga version catalog yang rusak dan
script yang di-apply tetapi tidak bisa dibaca (URL, di luar repo), dan file build / lockfile yang menunjuk ke luar
repo atau lebih dari 2 MB. Versi `resolutionStrategy { force '...' }` menggantikan versi yang ditulis hanya di modul
tempat force itu ditulis (force di `allprojects { }` / `subprojects { }` build file root berlaku untuk semua modul);
versi yang diubah lewat `eachDependency { useVersion(...) }` tidak terbaca tanpa menjalankan Gradle. Modul yang
foldernya diatur `projectDir` di settings ikut dibaca; yang foldernya tidak terbaca (variabel, di luar repo, atau
diatur dinamis seperti `children.each`) dicantumkan "tidak dicek". Modul yang punya `gradle.lockfile` memakai versi
dari lockfile (termasuk `compileOnly`, `kapt`, `ksp`); library yang tidak tercatat di lockfile tetap dicantumkan dengan
versi yang ditulis. Classpath alat build yang terpisah dari app (buildscript classpath, build file buildSrc dan
build-logic) tetap dicantumkan kecuali versinya persis sama dengan yang tercatat di lockfile; buildscript classpath
root memakai versi dari `buildscript-gradle.lockfile` bila ada. Script `apply from` yang dipakai beberapa modul dibaca untuk tiap modul. Lokasi temuan menunjuk ke file tempat
versi ditulis (`buildSrc`, `gradle.properties`, version catalog, atau build file).

Laporan tidak memuat daftar jalur API, cukup host backend dan jumlah jalurnya:
daftar jalur dari APK tidak bisa diandalkan, dan laporan yang beredar tidak boleh jadi
peta untuk penyerang.

## Pakai

Di Claude Code: `/mobilescan` atau minta "cek keamanan APK ini". Skill akan:

1. cek prasyarat (`--selfcheck`),
2. scan APK yang kamu tunjuk, baca JSON-nya,
3. kalau repo-nya ada (Flutter atau Android Gradle), scan kebocoran secret di file dan riwayat git
   (nilai secret tidak pernah dibaca Claude: gitleaks hanya mengeluarkan hash bergaram, bukan nilainya),
4. melaporkan temuan, memetakan ke file source, dan menyusun draft tiket untuk temuan
   yang menjadi urusan backend.

Untuk temuan secret, Claude hanya menunjukkan lokasi dan langkah perbaikan; kamu yang
mengedit baris itu dan merotasi secret-nya.

Status scan terakhir tanpa membuka laporan: `/mobilescan-status` (semua app) atau
`/mobilescan-status <nama app/paket>`. Contoh: `Todo [APK] 70 | sisa 2 dari 6 (1 critical, 1 high) | 3 beres, 1 dicek aman | 2 hari lalu`.
Dengan nama app, status juga menampilkan checklist tiap temuan: `[ ] belum`, `[v] dicek aman` (masih terdeteksi,
sudah diperiksa orang dan dinyatakan aman, dengan alasannya), `[x] beres` (hilang di scan terakhir, tetap tercatat
walau di-scan ulang). Scan tanpa gitleaks (`--no-gitleaks` atau gitleaks tak terpasang) tidak membuat secret jadi
beres: secret dari scan sebelumnya tetap `[ ] belum` dengan catatan "belum dicek ulang". Minta Claude menandai temuan yang sudah kamu cek, atau langsung:
`python3 scripts/history.py --cek F-3a9c1e "izin kamera hanya untuk scan QR"` (`--batal-cek` untuk membatalkan).
Tanda berlaku untuk satu app; kalau ID yang sama ada di beberapa app, tambahkan `--app <nama app>`.
Tanda pada secret menempel ke nilai secret-nya (hash bergaram, nilai aslinya tidak pernah dibaca), bukan
ke nomor baris: secret yang dirotasi atau diganti muncul lagi sebagai temuan baru. Garamnya per laptop
(`~/.venturo/mobilescan-history/secret-salt`), jadi ID secret berbeda antar laptop. ID tidak memuat nilai secret: isinya
hanya potongan hash, tidak bisa dikembalikan ke nilai aslinya. Riwayat dan tanda dicek aman juga hanya ada di laptop yang
melakukan scan: rekan yang memindai repo yang sama di laptopnya mendapat ID lain dan semua secret mulai lagi sebagai belum
dicek. Untuk mencocokkan laporan antarlaptop, pakai lokasi file dan commit, bukan ID. Scanner tidak bisa tahu secret sudah
dirotasi di layanannya: secret yang sudah dihapus dari file tetap muncul sebagai "masih di riwayat git" selama riwayat git
menyimpannya, dan tidak pernah tercatat beres. Key PEM dikenali dari isinya, bukan
header-nya; key PEM yang tak terbaca utuh (terpotong di biner) tidak bisa ditandai dicek aman. Setelah update
dari versi di bawah 0.8.1, secret tertanam di biner yang memuat key PEM atau lebih dari 5 key sejenis mendapat
ID baru: temuannya tidak tercatat beres, tapi tandanya perlu diulang sekali. Di laporan gabungan (APK + repo)
hal yang sama berlaku setelah update dari versi di bawah 0.8.2 untuk semua key dan secret yang tertanam di
kode APK: mulai versi itu ID gabungannya juga mengikuti nilai. Tanda pada secret
perlu diulang kalau file garam itu terhapus, atau kalau gitleaks di-update dan aturan yang mendeteksi
secret itu berganti nama. Kalau gitleaks tidak jalan (tidak terpasang / terlalu lama)
atau riwayat git tidak terbaca utuh, secret dari scan sebelumnya ditandai "belum dicek ulang", bukan beres.

APK Android native (tanpa `libflutter.so`) dinilai dengan aturan yang sama ditambah pembacaan kode
Kotlin/Java dari `classes.dex` tanpa decompile: string yang dipakai kode dan method yang dipanggil, hanya dari
kelas yang bukan library dikenal. Dari situ dicek secret ber-prefiks khas, key Supabase/JWT/Google, URL http,
transformasi Cipher lemah (DES, RC4, AES/ECB) dan RSA PKCS#1, WebView dengan JavaScript, obfuscation R8, serta
postur baik (AES-GCM, Android Keystore, pin `sha256/` OkHttp). Belum dicek di app native: MD5/SHA-1, `"AES"` tanpa
mode, Sentry setUser, pelacakan lokasi, dan log. Kode C/C++ di library `.so` milik app (NDK) belum dibaca,
hanya namanya yang dicocokkan dengan lib keamanan yang dikenal.

`--source` menerima repo Flutter (folder berisi `pubspec.yaml`) atau repo Android Gradle. Di repo Gradle,
modul app dikenali dari plugin `com.android.application` (termasuk alias version catalog), bukan dari nama
folder `app`. Kalau ada lebih dari satu modul app, scan berhenti dan menyebut daftarnya; jalankan ulang dengan
`--source <repo>/<modul>`. Project satu modul (plugin app di `build.gradle(.kts)` root, di sebelah
`settings.gradle`) juga dikenali. Folder `android/` milik repo Flutter, React Native, atau Cordova/Capacitor
ditolak, karena kode Dart/JavaScript di folder induknya ikut APK: untuk Flutter jalankan `--source` ke root
repo Flutter; repo React Native / Cordova / Capacitor belum didukung lewat `--source` (scan APK-nya saja).
Repo library murni (hanya `com.android.library`) cukup dicek secret dan file
kredensialnya. Yang dianggap ikut ke APK: `src/<varian>/` semua modul Android kecuali source set tes,
`build.gradle(.kts)` semua modul Android, termasuk library (nilai `buildConfigField` / `resValue` masuk APK),
`google-services.json` modul app,
dan `secrets.properties` / `local.defaults.properties` plugin Secrets Gradle (`secrets.properties` juga masuk
daftar file kredensial). Library di repo yang sama dianggap dipakai app (arah aman). Konfigurasi dibaca dari
manifest dan gradle modul app: minSdk/targetSdk berupa angka atau `libs.versions.*` dari
`gradle/libs.versions.toml`; ekspresi lain ditandai tak pasti. Manifest per flavor / build type dicatat
"cek di APK varian itu". Kode Kotlin/Java dari source tidak dibaca. Di laporan gabungan, paket APK dicocokkan
dengan `applicationId` plus `applicationIdSuffix`, dan versi dicek dari git tag lalu `versionName`.
`applicationId` berupa variabel (`APP_ID`, `"${appId}"`, `project.property("appId")`) dicari nilainya di
`gradle.properties` dan `val`/`def`/`ext` build file; tidak ditulis sama sekali = `namespace` (perilaku AGP).

App lintas platform dikenali dari nama file di APK: React Native (`assets/index.android.bundle`,
`libreactnativejni.so`/`libreactnative.so`), Cordova/Ionic/Capacitor (`cordova.js` di `assets/www` atau
`assets/public`, `assets/capacitor.config.json`), Xamarin/.NET MAUI (`libmonodroid.so`, `libmonosgen-2.0.so`,
`libxamarin-app.so`), dan Unity (`libunity.so`, `libil2cpp.so`). App seperti ini tidak diberi skor, dan
laporan menyebut framework, letak kodenya, dan alasannya. Temuan dari manifest dan secret tetap dilaporkan.

Batas scan secret: gitleaks tidak membaca file biner (`classes.dex`, `resources.arsc`, framework native),
arsip di dalam app, gambar/svg/pdf/`node_modules`, file teks UTF-16, git stash, submodule, pesan commit,
secret yang hanya ada di merge commit, dan beberapa kasus repo yang jarang (lengkapnya di laporan). Laporan
menyebut daftar ini, jadi "0 secret" berarti tidak ada secret di file yang terbaca, bukan bersih total.
Tanda ini hanya mengubah checklist, bukan skor atau laporan.
`belum di-scan` berarti tidak ada data, bukan aman; hasil lebih dari 7 hari ditandai sudah lama.

Setiap scan (APK, IPA, source, gabungan) dicatat di riwayat lokal laptop ini,
`~/.venturo/mobilescan-history/<paket>/<jenis>/` (`last.json` + `prev.json`, plus `dicek.json` per app), **tidak** di repo mana pun.
ID temuan tetap antar scan (dari aturan + lokasi, mis. `F-3a9c1e`), jadi laporan JSON (`previous_scan`)
dan HTML menandai temuan yang baru, masih ada, dan sudah beres dibanding scan sebelumnya.
Lokasi riwayat bisa dipindah dengan env `MOBILESCAN_HISTORY_DIR`.

Langsung dari terminal, tanpa Claude:

```bash
"$MOBILESCAN_PY" scripts/cli.py app-release.apk -o ./hasil --format json
"$MOBILESCAN_PY" scripts/cli.py app-release.ipa -o ./hasil            # iOS: scan IPA statik
"$MOBILESCAN_PY" scripts/cli.py app-release.apk --fail-under 70 --quiet   # gate CI
"$MOBILESCAN_PY" scripts/cli.py app-release.apk --source ./my_app -o ./hasil   # APK + repo, satu laporan
"$MOBILESCAN_PY" scripts/cli.py app-release.apk --source ./my_app -o ./hasil --format html   # + 3 laporan HTML: gabungan, apk, source
"$MOBILESCAN_PY" scripts/cli.py --source ./monorepo/mobile --no-gitleaks   # cepat: tanpa scan secret gitleaks
```

Untuk IPA, exit `2` berarti input tidak valid atau scan gagal (misalnya memori atau disk habis).
Dengan `--fail-under N`, exit `1` jika skor di bawah N, termasuk saat cakupan terbatas.
Jika skor memenuhi ambang tetapi cakupan kode iOS terbatas, exit `3`. App yang tidak diberi skor
(kode utama tidak terbaca atau app lintas platform, lihat di atas) juga exit `3`, karena lolos ambang tidak bisa dibuktikan.
Laporan tetap tersedia untuk exit `1` dan `3`. Tanpa ambang, scan yang selesai menghasilkan
exit `0` meskipun cakupan terbatas. Periksa `scan_meta.code_limited` dan alasan di laporan.

Monorepo (app Flutter di subfolder, mis. `mobile/` di samping `server/` dan `web/`): tunjuk folder app-nya.
Secret dan file kredensial di luar folder itu tetap dilaporkan, tapi di bagian terpisah "Di luar app"
(JSON: `outside_app`), tidak ikut dihitung sebagai temuan app. Secret lama di riwayat git yang file-nya pernah di-rename
ke folder app tetap dihitung temuan app, walau file itu sekarang ada di luar folder app. Hanya rename sesudah commit
secret yang diikuti: file baru milik server di path bekas app tetap di luar app. File yang pernah ada di `lib/` tetap
dihitung ikut APK walau kemudian dipindah, termasuk saat app-nya masih di folder lain (mis. di root, lalu pindah ke
`mobile/`).

Riwayat git dibaca dengan cara yang sama apa pun setelan git di laptop (warna, tanda tangan commit, commit pertama
disembunyikan, awalan path, file pindahan dan salinan, batas file besar, format tanggal dan log, encoding log), tanpa
mengubah setelan itu. Bila setelan seperti ini aktif, butuh git 2.31 atau lebih baru. Kalau setelannya tak bisa ditimpa
atau git gagal / memberi peringatan saat membaca riwayat (setelan usang atau salah, objek git hilang), laporan menulis
riwayat git tidak terbaca utuh beserta alasannya (JSON: `gitleaks.history_unread`); secret yang masih terbaca tetap
dilaporkan.

## Isi plugin

- `skills/mobilescan/SKILL.md`: instruksi untuk Claude.
- `commands/mobilescan-status.md`: perintah `/mobilescan-status`.
- `scripts/`: mesin scan **statik**. `cli.py` (pintu masuk), `cli_selfcheck.py` (`--selfcheck`, bagian IPA di `ios_cli_selfcheck.py`), `doctor.py` (cek tool di mesin), `facts.py` (ambil fakta dari
  APK), `rules.py` (fakta jadi temuan, urutan aturan + postur baik), `rules_manifest.py`
  (aturan manifest, sertifikat, NSC), `rules_dart.py` (aturan resources, secret gitleaks,
  kode Dart), `dex_strings.py` (string dan panggilan method kode Kotlin/Java dari DEX, APK native),
  `rules_dex.py` (aturan kode APK native), `cvss_map.py` (vektor CVSS v4.0 tiap aturan),
  `findings.py` (temuan + skor), `source_config.py` (konfigurasi Android dari source,
  aturan sama dengan scan APK), `osv.py` (library dengan celah dikenal dari
  pubspec.lock dan library Gradle, database OSV offline), `gradle_libs.py` (daftar library repo Gradle +
  pemakaiannya), `maven_version.py` (urutan versi Maven), `mobilescan.py`
  (rakit laporan), `render.py` (HTML, dipakai APK & iOS), `render_source.py` (HTML scan source / gabungan, hanya bila diminta), `merge.py`
  (gabung APK + source jadi satu laporan, deterministik), `history.py` (ID temuan tetap,
  riwayat scan lokal, perbandingan, status; hanya stdlib), `source_scan.py` (scan repo),
  `gradle_project.py` (repo Android Gradle: modul app dan file yang ikut APK), `git_settings.py` (setelan git yang dipaksakan saat membaca riwayat), `version_match.py` (versi APK
  vs repo), `cross_platform.py` (deteksi app React Native/Cordova/Xamarin/Unity),
  `ios_bridge.py` (jembatan: petakan temuan iOS ke skema `Findings` + skor di sini),
  `ios/` (alur pemeriksaan IPA dan modul analisis di bawah).
  `firebase_guidance.py` menyimpan panduan verifikasi Firebase untuk kedua platform. Cek mandiri:
  `"$MOBILESCAN_PY" scripts/cli.py --selfcheck`.

### Menambah dukungan teknologi iOS

1. Tambahkan penanda di `ios/technologies.py` berdasarkan artefak paket atau metadata
   yang sudah dibaca `ios/macho_analyzer.py`. Deteksi beberapa komponen secara independen.
2. Jika perlu membaca format khusus, tambahkan modul di `ios/analyzers/` mengikuti
   `flutter.py`. Daftarkan di `_SPECIALISTS` dalam `analyzers/__init__.py`. Isi
   `FRAMEWORKS` hanya dengan framework yang ditangani modul itu sendiri.
3. Gunakan kembali string dari `ios/binary_text.py`. Pemeriksaan biner utama
   di `analyzers/native.py` dan konfigurasi di `ios/info_plist.py` berlaku untuk semua IPA.
   Biarkan `ios/ios_scanner.py` mengatur urutan kerja.
4. Catat cakupan aktual di `ios/report_coverage.py` dan gabungkan hasil melalui
   `ios_bridge.py`. Periksa paket campuran, artefak hilang, dan biner terenkripsi.

Kode di sini milik plugin sendiri. Scan APK/source berasal dari riset flutterscan (commit
`0837025`, 2026-12-09); scan statik iOS diadaptasi dari plugin venturo-flutter-security dan
dipetakan ke skema laporan tunggal di sini. Bagian dinamis (frida/mitm/MobSF), capture HTTPS,
dan lapisan AI tidak ikut. Perubahan aturan statik berikutnya dilakukan di sini.
