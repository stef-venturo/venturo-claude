---
name: analyze
description: Interpretasikan ringkasan terfilter dari hasil scan yang sudah dipilih pengguna.
disable-model-invocation: true
---

Jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/report.py" --mode analyze -- "<path JSON laporan atau manifest>"` dengan path sebagai satu argumen shell literal. Gunakan hanya JSON keluaran script. Jangan buka input atau artefak mentah dengan alat lain, termasuk saat terjadi error. Bedakan temuan engine dari saran AI. Prioritaskan berdasarkan severity yang tersedia dan panduan katalog. Untuk temuan di luar katalog sebutkan jumlahnya tanpa menebak detail. Jika captured_requests nol atau null, nyatakan cakupan HTTP kosong atau belum diketahui. Jangan menjalankan pengujian tambahan.
