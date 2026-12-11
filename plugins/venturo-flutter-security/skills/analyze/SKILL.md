---
name: analyze
description: Jelaskan ringkasan terfilter dari laporan.
disable-model-invocation: true
---

Jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/report.py" --mode analyze -- "<path laporan JSON atau manifest>"` dengan path sebagai satu argumen shell literal.

Gunakan hanya JSON adapter. Prioritaskan menurut severity dan katalog, lalu bedakan temuan engine dari saran AI. Untuk aturan di luar katalog, sebutkan jumlahnya. Cakupan HTTP nol berarti kosong, null berarti belum diketahui. Analisis ini hanya membaca ringkasan.
