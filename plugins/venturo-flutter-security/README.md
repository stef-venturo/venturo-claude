# Venturo Flutter Security

Untuk mencoba dari branch ini di Claude Code, daftarkan clone lokal dengan `/plugin marketplace add /path/ke/venturo-claude`, lalu jalankan `/plugin install venturo-flutter-security@venturo-tools`. Setelah plugin tersedia di branch `production`, marketplace tim dapat dipakai sesuai [panduan repo](../../README.md#installation). Engine Python disertakan dalam plugin; clone `flutter-sec-scanner` terpisah tidak diperlukan untuk menjalankannya.

## Instalasi bertahap

Plugin sudah menyertakan engine Python. Mulai dengan Python 3.10+ untuk static scan, audit log, dan membaca laporan yang sudah ada. Sebelum static scan, skill memeriksa tool opsional sesuai jenis file. Scan dasar tetap berjalan jika tool tambahan belum terpasang.

| Alur | Prasyarat dan pilihan |
|---|---|
| Static APK | Python 3.10+. Tambahkan JADX, Semgrep, Gitleaks, Blutter, atau Android SDK Build-Tools jika perlu pemeriksaan tambahan. |
| Static IPA | Python 3.10+. LIEF opsional untuk audit Mach-O lebih lengkap. Paketnya ada di `requirements.txt`. Gitleaks juga opsional. |
| Audit log lokal atau ringkasan laporan | Python 3.10+ dan file log atau laporan yang sudah tersedia. |
| HTTP live Android | ADB, emulator sistem, mitmdump, port proxy tersedia (default 8080), dan build staging yang memakai proxy Android serta mempercayai CA debug. |
| Audit log live Android | ADB, perangkat uji terhubung, aplikasi sudah dibuka, dan terminal interaktif. |

Untuk melihat tool tambahan yang tersedia, jalankan `python3 plugins/venturo-flutter-security/scripts/preflight.py --platform android` dari root repo. Ganti `android` dengan `ios` untuk IPA. Pemeriksaan ini hanya memeriksa ketersediaan tool lokal dan tidak memasang paket.

Dependensi perangkat dipasang terpisah melalui sumber yang disetujui tim. Plugin menggunakan tool lokal yang sudah terpasang.

## Alur

1. **Static Android/iOS:** berikan path `.apk` atau `.ipa` ke `/venturo-flutter-security:static`. Skill menjalankan preflight, engine memindai paket secara lokal, lalu Claude menjelaskan temuan dari ringkasan terfilter dan memberi tautan laporan.
2. **Dynamic dari file:** berikan file log Android/iOS untuk audit, atau berikan laporan JSON maupun manifest sesi yang sudah selesai untuk analisis hasil.
3. **HTTP live Android:** jalankan `/venturo-flutter-security:dynamic com.example.staging api.staging.example`. Pilih emulator. Tunggu perekam siap, buka aplikasi, lalu jelajahi halaman. Claude mengikuti penghitung request dan menyelesaikan laporan saat Anda mengatakan “selesai”. Penghitung mencakup request emulator ke hostname yang dipilih. Gunakan emulator khusus untuk satu aplikasi uji.
4. **Penjelasan hasil:** setelah laporan tersedia, Claude menjelaskan temuan dan cakupan yang relevan, lalu memberi tautan ke file yang dibuat. Minta angka saja untuk melewati analisis, atau pakai `/venturo-flutter-security:analyze` untuk membaca hasil kembali.

Mode `scripts/report.py --mode android-devices` menampilkan emulator dan perangkat yang terhubung ke ADB sistem. Jika ada lebih dari satu target, gunakan `--device <serial>`. Untuk live Flutter, pilih AVD yang di-boot melalui mode `android-boot`, lalu gunakan `--startup-proxy` saat capture. Gunakan nilai `--proxy-port` yang sama pada kedua perintah. Mode ini mengembalikan `proxy_port` dan `proxy_listener` untuk listener di `127.0.0.1` pada port pilihan, serta status proxy global Android. Pengaturan proxy global dapat berbeda dari konfigurasi emulator. Jumlah request terekam tetap menjadi ukuran cakupan HTTP.

Audit log live menunggu konfirmasi pengguna dan berhenti jika koneksi ADB atau proses aplikasi berubah. Hasilnya berisi audit log, dengan cakupan HTTP nol. Untuk membaca cakupan trafik dari sesi scanner yang sudah berjalan, berikan manifest hasil sesi tersebut.

| Perintah | Hasil |
|---|---|
| `/venturo-flutter-security:static "build/demo.apk"` | Engine lokal memindai APK atau IPA. Claude menyampaikan jumlah temuan dan lokasi laporan di direktori laporan pengguna. |
| `/venturo-flutter-security:dynamic "runtime.log" ios` | Engine lokal memeriksa log aplikasi untuk indikasi kredensial tercatat dan membuat laporan. |
| `/venturo-flutter-security:dynamic "hasil/manifest.json"` | Menampilkan jumlah temuan dan cakupan sesi runtime yang sudah selesai. |
| `/venturo-flutter-security:dynamic com.example.staging` | Meminta domain API dan merekam jumlah request sampai pengguna menyatakan selesai. |
| `/venturo-flutter-security:analyze "hasil/report.json"` | Claude menjelaskan hasil berdasarkan angka dan panduan aturan dari katalog lokal. |

### Validasi HTTPS Flutter

Gunakan build debug dari source staging yang dikonfigurasi untuk memakai proxy dan mempercayai CA khusus pengujian sambil tetap memvalidasi sertifikat TLS. Jalur ini bergantung pada konfigurasi klien HTTP di aplikasi. Perekam mencatat jumlah CONNECT, kegagalan TLS klien, dan request HTTP dalam scope. Header, body, serta token tidak disimpan. Jika CONNECT atau TLS teramati tetapi request masih nol, cakupan HTTP belum terverifikasi.

Adapter dapat dijalankan dari terminal lokal tanpa akun Claude. Gunakan `--mode android-boot -- <nama-AVD>`, lalu `--mode android-http-live --startup-proxy --device <serial> --scope-domain <hostname> -- <package>`. Buat file penanda `selesai` pada path yang dicetak adapter untuk menutup sesi dan menulis laporan. Jika proxy berhenti saat sesi berjalan, adapter membuat laporan parsial. Jika proses adapter ikut terhenti, hitungan terakhir tersedia di `capture-status.json` dalam folder sesi. Laporan memuat peringatan bila pemulihan proxy gagal.

## Laporan dan diagnostik

Laporan dan artefak sesi disimpan di `~/.venturo-flutter-security/`, di luar folder proyek. Adapter hanya menampilkan ringkasan terfilter. Jika engine gagal, pesan menampilkan kode keluar dan lokasi `engine-error.log` untuk diperiksa pengguna secara lokal. Jika proxy gagal saat startup dengan pesan yang belum dikenali, baris terakhir yang tersedia ditulis ke `proxy-startup.log` untuk diperiksa secara lokal. Simpan laporan, log, dan kredensial di luar Git dan percakapan Claude.
