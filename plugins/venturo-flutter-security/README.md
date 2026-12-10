# Venturo Flutter Security

Untuk mencoba dari branch ini di Claude Code, daftarkan clone lokal dengan `/plugin marketplace add /path/ke/venturo-claude`, lalu jalankan `/plugin install venturo-flutter-security@venturo-tools`. Setelah plugin tersedia di branch `production`, marketplace tim dapat dipakai sesuai [panduan repo](../../README.md#installation). Engine Python disertakan dalam plugin; clone `flutter-sec-scanner` terpisah tidak diperlukan untuk menjalankannya.

## Instalasi bertahap

Plugin sudah menyertakan engine Python. Mulai dengan Python 3.10+ untuk static scan, audit log, dan membaca laporan yang sudah ada. Sebelum static scan, skill memeriksa tool opsional sesuai jenis file. Scan dasar tetap berjalan jika tool tambahan belum terpasang.

| Alur | Prasyarat dan pilihan |
|---|---|
| Static APK | Python 3.10+. Tambahkan JADX, Semgrep, Gitleaks, Blutter, atau Android SDK Build-Tools jika perlu pemeriksaan tambahan. |
| Static IPA | Python 3.10+. LIEF opsional untuk audit Mach-O lebih lengkap. Paketnya ada di `requirements.txt`. Gitleaks juga opsional. |
| Audit log lokal atau ringkasan laporan | Python 3.10+ dan file log atau laporan yang sudah tersedia. |
| Dynamic live Android | Emulator/perangkat uji, domain staging berizin, dan perekam HTTP (`mitmdump`). Frida hanya diperlukan bila metode perekaman pada build uji membutuhkannya. |
| Dynamic live iOS | Simulator di Mac dengan Xcode atau iPhone uji, domain staging berizin, dan metode perekaman yang berfungsi: Flutter HTTP profiler pada build yang mendukungnya atau proxy `mitmdump`. |
| Eksplorasi UI otomatis | Tool kontrol perangkat pada host Claude; Maestro dan Java hanya diperlukan jika memilih menjalankan flow Maestro. Login dilakukan pengguna langsung di aplikasi. |

Untuk melihat tool tambahan yang tersedia, jalankan `python3 plugins/venturo-flutter-security/scripts/preflight.py --platform android` dari root repo. Ganti `android` dengan `ios` untuk IPA. Pemeriksaan ini hanya memeriksa ketersediaan tool lokal dan tidak memasang paket.

## Alur

1. **Static Android/iOS:** berikan path `.apk` atau `.ipa` ke `/venturo-flutter-security:static`. Skill menjalankan preflight, engine memindai paket secara lokal, lalu Claude menerima jumlah temuan dan path laporan HTML/JSON.
2. **Dynamic dari rekaman:** siapkan JSON scope berisi `allowed_domains` staging dan path rekaman trafik; berikan ke `/venturo-flutter-security:dynamic`. Engine memproses hanya data dalam scope. Audit `.log`/`.txt` adalah audit log saja, bukan pengujian API.
3. **Dynamic live Android/iOS:** minta sesi live dengan paket aplikasi, domain staging, dan perangkat uji. Wizard interaktif menyiapkan perekam, aplikasi dijelajahi pada perangkat, lalu hasil diproses setelah request dalam scope terekam. Claude dapat membantu navigasi jika host menyediakan kontrol perangkat; pengguna mengetik kredensial langsung di aplikasi.
4. **Analisis opsional:** `/venturo-flutter-security:analyze` menjelaskan ringkasan terfilter dari laporan yang sudah dipilih. Penjelasan AI bukan temuan baru dari engine.

`captured_requests: 0` berarti pengujian API belum memiliki bukti trafik dalam scope. `captured_auth_requests: 0` berarti cakupan endpoint setelah login belum terbukti. Sesi live memerlukan terminal interaktif dan kontrol perangkat; tanpa keduanya Claude tidak dapat menyelesaikan eksplorasi UI secara mandiri.

| Perintah | Hasil |
|---|---|
| `/venturo-flutter-security:static "build/demo.apk"` | Engine lokal memindai APK atau IPA. Claude menyampaikan jumlah temuan dan lokasi laporan di output/flutter-security/. |
| `/venturo-flutter-security:dynamic "runtime.log" ios` | Engine lokal memeriksa log aplikasi untuk indikasi kredensial tercatat dan membuat laporan. |
| `/venturo-flutter-security:dynamic "hasil/manifest.json"` | Menampilkan jumlah temuan dan cakupan sesi runtime yang sudah selesai. |
| `/venturo-flutter-security:dynamic "scope-staging.json"` | Engine menjalankan pengujian dynamic terhadap rekaman dan domain dalam konfigurasi scope. |
| `/venturo-flutter-security:analyze "hasil/report.json"` | Claude menjelaskan hasil berdasarkan angka dan panduan aturan dari katalog lokal. |

Adapter menyaring keluaran scanner dan pesan error. Nama aplikasi, potongan bukti, serta teks bebas dari laporan tidak masuk ke ringkasan adapter. Wizard live interaktif dapat menampilkan detail sesi di terminal, sehingga terminal yang dapat dibaca Claude perlu diperlakukan sebagai akses sensitif. Laporan lengkap di disk tetap sensitif. Hook plugin membatasi akses langsung alat file pada lokasi artefak yang dikenal. Shell umum, alat lain, dan file di luar lokasi yang dikenali tetap mengikuti izin sistem pengguna. Untuk isolasi penuh, jalankan proses scanner dan agent dengan hak akses filesystem terpisah.
