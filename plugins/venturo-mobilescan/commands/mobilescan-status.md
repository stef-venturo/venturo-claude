---
description: Status scan mobilescan per app (skor, sisa temuan, yang sudah beres atau dicek aman, umur hasil) tanpa membuka laporan; juga untuk menandai temuan dicek aman
argument-hint: "[nama app atau paket, kosong = semua]"
allowed-tools: Bash(python3:*), Bash(python:*), Bash(py:*)
---

Tampilkan status scan mobilescan, atau tandai temuan dicek aman, dari riwayat lokal di laptop ini (`~/.venturo/mobilescan-history/`).
Riwayat tidak ada di repo mana pun: scan di laptop lain tidak terlihat di sini.

Jalankan (hanya butuh Python standar, tanpa venv):

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" $ARGUMENTS
```

Di Windows, bila `python3` tidak ada, pakai `py` atau `python` dengan argumen yang sama.

Tampilkan keluarannya apa adanya. Tanpa nama app: satu baris per app per jenis scan.
Dengan nama app: baris itu ditambah checklist semua temuan yang pernah muncul:

```
Todo [APK] 70 | sisa 2 dari 6 (1 critical, 1 high) | 3 beres, 1 dicek aman | 2 hari lalu
    [ ] belum       S-2b4b29   critical Kemungkinan secret (aws-access-token) [lib/core/keys.dart:17]
    [ ] belum       F-91c0de   high     ... [AndroidManifest.xml] (baru)
    [v] dicek aman  F-3a9c1e   medium   Izin kamera [AndroidManifest.xml] (alasan: hanya untuk scan QR)
    [x] beres       F-a3abf1   low      minSdk 24, ... [android/app/build.gradle.kts]
    laporan: /path/report-app.html
```

- `sisa` = temuan yang masih muncul di scan terakhir dan belum dicek aman. Severity di dalam kurung
  hanya menghitung sisa itu.
- `beres` = pernah muncul, hilang di scan terakhir. Tetap tercatat beres walau sudah di-scan ulang berkali-kali.
  Kalau muncul lagi, kembali jadi `belum`.
- `(belum dicek ulang: scan secret tidak jalan atau tidak lengkap)` = secret dari scan
  sebelumnya, tapi scan terakhir tidak menjalankan gitleaks (`--no-gitleaks` atau gitleaks tak terpasang) atau riwayat
  git-nya tidak terbaca utuh. Tetap dihitung `sisa`, BUKAN beres. Sarankan scan ulang
  dengan gitleaks untuk memastikan.
- `dicek aman` = masih terdeteksi, tapi sudah diperiksa orang dan dinyatakan aman. Skor dan laporan scan
  tidak berubah; hanya checklist ini.

## Menandai temuan dicek aman

Hanya bila user sendiri yang bilang temuan itu aman dan memberi alasannya. Jangan pernah menandai atas
inisiatif sendiri. Untuk secret, tandai hanya bila user memastikan itu bukan key asli (mis. key palsu
untuk tes); secret asli harus dihapus dan dirotasi, bukan diterima.
Kalau alasannya belum ada, tanyakan dulu.

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" --cek <ID> "<alasan>"
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" --batal-cek <ID>
```

Tanda berlaku untuk satu app saja. Temuan umum (mis. allowBackup) punya ID yang sama di banyak app; kalau
ID itu ada di beberapa app, perintah menolak dan minta app dipilih. Tambahkan `--app <nama app>` (nama
atau paket yang sedang dibahas user), jangan memilih sendiri:

```bash
python3 "${CLAUDE_PLUGIN_ROOT}/scripts/history.py" --cek <ID> --app <nama app> "<alasan>"
```

Nama atau paket yang persis sama didahulukan (`com.acme.todo` tidak ikut memilih `com.acme.todo.staging`).
Kalau `--app` disebut tapi app itu tidak punya ID tersebut, perintah menolak (tidak pindah ke app lain).
ID berakhiran `-2`, `-3` adalah temuan kembar yang hanya dibedakan urutan, jadi tandanya bisa pindah ke
temuan lain; perintah menolak menandainya. Sampaikan ke user bahwa temuan itu harus dibereskan, bukan diterima.
Begitu juga temuan secret tertanam yang memuat key PEM tak terbaca utuh (terpotong di biner): ID-nya tidak bisa
mengikuti nilai key, jadi perintah menolak menandainya.
Tanda pada secret menempel ke nilai secret-nya: kalau secret itu dirotasi atau diganti, yang baru muncul
sebagai temuan baru dan perlu dicek ulang.
Alasan yang diawali `-` (mis. `-n/a`) ditulis setelah `--`: `--cek <ID> --app <nama app> -- "-n/a"`.

Tanda ini disimpan di laptop ini saja (`dicek.json` di folder riwayat app), tidak di repo.

Aturan saat menjelaskan hasil:

- `belum di-scan` artinya tidak ada data, BUKAN aman. Tawarkan scan dengan skill mobilescan.
- Baris bertanda `sudah lebih dari 7 hari` sudah lama: sebut bahwa hasilnya mungkin tidak mencerminkan
  build sekarang dan tawarkan scan ulang.
- `(belum dicek ulang: scan secret tidak jalan atau tidak lengkap)` = secret dari scan
  sebelumnya yang tidak bisa dicek di scan terakhir (gitleaks tidak terpasang atau terlalu lama, atau riwayat git tidak
  terbaca utuh). Jangan menyebutnya beres atau aman.
- `(baru)` = muncul pertama kali di scan terakhir. Teks dalam `[...]` = lokasi temuan (file dan baris), pakai
  ini untuk memastikan ID mana yang dimaksud user sebelum menandai.
- Jangan membuka atau membaca ulang laporan kecuali user memintanya; perintah ini untuk ringkasan cepat.
