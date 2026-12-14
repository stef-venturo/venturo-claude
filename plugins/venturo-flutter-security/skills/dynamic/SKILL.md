---
name: dynamic
description: Audit log Android/iOS dan jelaskan laporan dynamic yang sudah tersedia.
disable-model-invocation: true
---

Jalankan adapter `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/report.py" --mode <mode> -- "<input>"`. Kutip input sebagai satu argumen shell literal.

**Sesi HTTP live Android**
1. Minta package dan hostname API staging bila belum diberikan. Jalankan `--mode android-devices`, konfirmasi emulator bila ada beberapa. Untuk boot seperti wizard, tampilkan pilihan dari `--mode android-boot`, lalu jalankan `--mode android-boot -- <nama-AVD>` untuk emulator yang mati. Jika emulator sudah aktif dan konfigurasi boot belum diketahui, tawarkan restart dengan proxy. Minta izin sebelum menutup sesi aktif. Gunakan serial keluaran boot.
2. Gunakan emulator uji khusus dan build staging yang mendukung proxy Android serta mempercayai CA mitmproxy untuk debug. Jalankan adapter sebagai proses background yang tetap hidup: `--mode android-http-live --device <serial> --scope-domain <hostname> -- <package>`. Tambahkan opsi `--startup-proxy` sebelum `--` hanya jika boot dengan proxy berhasil. Build Flutter memerlukan sesi boot dengan proxy. Gunakan nilai `--proxy-port` yang sama untuk boot dan capture jika mengganti port 8080. Tunggu pesan “Perekam siap”. Jika gagal, jelaskan pesan engine.
3. Setelah siap, buka aplikasi pada emulator pilihan lewat kontrol perangkat yang tersedia, atau minta pengguna membukanya. Pengguna login dan berpindah halaman sendiri. Sampaikan penghitung dari stdout. “Perekam siap” berarti uji lokal dari emulator melalui ADB reverse berhasil. Laporkan CONNECT, kegagalan handshake TLS klien, dan request HTTP secara terpisah. Penghitung CONNECT mencocokkan hostname persis. CONNECT nol juga bisa terjadi jika proxy menerima alamat IP. Jika tetap nol setelah memuat data, periksa domain, dukungan proxy klien Flutter dan trust CA build. Port terbuka saja belum membuktikan request tertangkap.
4. Tunggu pengguna mengatakan “selesai”. Baru buat file kosong di path penanda yang dicetak proses dengan `touch`, lalu tunggu proses mengembalikan artefak. Jelaskan jumlah request dari emulator ke hostname itu, batas cakupan dan tautan laporan. Nol request berarti cakupan HTTP belum diperoleh. Setelah sesi yang memakai proxy saat boot, tawarkan menutup emulator agar boot berikutnya memakai jaringan normal. Sesi ini mengukur trafik, pengujian otorisasi tidak dijalankan.

- **Log .log/.txt:** gunakan `runtime-android` atau `runtime-ios` sesuai platform.
- **Laporan JSON atau manifest:** gunakan `analyze`, atau `summary` jika pengguna hanya meminta angka. Untuk konfigurasi scope, minta manifest sesi yang sudah selesai agar bisa membaca hasilnya.

Setelah audit log selesai, gunakan `analyze` pada laporan yang dikembalikan adapter. Laporkan jumlah baris jika tersedia dan jelaskan bahwa audit log hanya mencakup log runtime. Untuk laporan HTTP yang sudah ada, jelaskan jumlah request dalam scope, jumlah request dengan autentikasi, dan batas cakupannya.

Tampilkan tautan Markdown ke file yang dikembalikan di `artifacts` setelah penjelasan. Gunakan path absolut dan apit target berisi spasi dengan `<...>`. Gunakan keluaran terfilter. Simpan log, trafik, dan kredensial di luar percakapan.
