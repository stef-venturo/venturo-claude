---
name: static
description: Jalankan static scan APK/IPA lokal dengan engine, lalu tawarkan analisis AI atas ringkasan hasil.
disable-model-invocation: true
---

Jika path APK/IPA belum diberikan, minta pengguna memilih file. Dari ekstensi file tentukan platform android (.apk) atau ios (.ipa), lalu jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/preflight.py" --platform <platform>`. Preflight hanya mengembalikan nama tool dan petunjuk instalasi. Sebutkan singkat jika ada tool opsional yang kurang, lalu lanjutkan scan. Jika Python tidak tersedia, arahkan pengguna memasang Python 3.10 atau lebih baru. Gunakan path APK/IPA sebagai satu argumen shell literal dan jalankan `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/report.py" --mode scan -- "<path>"`. Gunakan hanya keluaran adapter. Sampaikan angka temuan dan lokasi hasil. Jika pengguna meminta analisis AI dalam instruksi yang sama, jalankan mode analyze pada path report dari adapter lalu jelaskan ringkasan itu. Jika belum diminta, tanyakan apakah pengguna ingin analisis AI setelah menyampaikan hasil. Jangan membaca isi APK/IPA, laporan lokal, atau log lewat alat lain. Jika proses gagal, sampaikan pesan singkat dari adapter dan minta informasi yang diperlukan untuk melanjutkan.
