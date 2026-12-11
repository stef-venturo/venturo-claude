---
name: static
description: Pindai APK atau IPA secara lokal dan tampilkan ringkasan.
disable-model-invocation: true
---

Minta path APK/IPA jika belum diberikan. Python 3.10+ diperlukan. Pilih `android` untuk APK dan `ios` untuk IPA.

1. Jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/preflight.py" --platform <platform>`. Sebutkan tool opsional yang belum tersedia dan lanjutkan.
2. Jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/report.py" --mode scan -- "<path>"`. Kutip path sebagai satu argumen shell literal.
3. Gunakan mode `analyze` pada path laporan dari JSON adapter. Jelaskan temuan dan prioritas singkat dari ringkasan terfilter. Pisahkan hasil engine dan saran AI. Jika pengguna meminta angka saja, lewati analisis.
4. Di bawah penjelasan, tampilkan tautan Markdown dengan label format untuk file yang ada di `artifacts`. Pakai path absolut yang dikembalikan adapter. Apit target berisi spasi dengan `<...>`.

Gunakan hanya keluaran adapter. Jika gagal, sampaikan pesan, kode keluar, dan lokasi log bila tersedia. Pengguna memeriksa log secara lokal.
