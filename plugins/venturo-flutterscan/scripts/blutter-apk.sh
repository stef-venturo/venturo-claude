#!/usr/bin/env bash
# Jalankan Blutter pada 1 APK Flutter → direktori output (pp.txt, asm/, dll).
# Hasilnya dipakai `cli.py <apk> -b <out-dir>` (atau otomatis lewat `cli.py <apk> --full`).
# Pakai:
#   ./blutter-apk.sh <app.apk> [out-dir]
# Override: BLUTTER_WORK=/path/blutter-work ./blutter-apk.sh app.apk
set -euo pipefail

BW="${BLUTTER_WORK:-$HOME/.venturo/blutter-work}"
APK="${1:-}"
[ -n "$APK" ] || { echo "pakai: $0 <app.apk> [out-dir]"; exit 1; }
[ -f "$APK" ] || { echo "APK tak ditemukan: $APK"; exit 1; }
base="$(basename "${APK%.apk}" | tr ' ' '_')"
OUT="${2:-$BW/out_$base}"

for p in "$BW/venv/bin/python" "$BW/blutter/blutter.py"; do
  [ -e "$p" ] || { echo "setup Blutter tak lengkap: $p tak ada (jalankan setup-blutter.sh / set BLUTTER_WORK)"; exit 1; }
done
"$BW/venv/bin/python" -c 'import elftools, requests' 2>/dev/null \
  || { echo "venv Blutter belum lengkap (pyelftools/requests tak ter-import): jalankan ulang setup-blutter.sh"; exit 1; }
# capstone: prefix lokal (dibangun setup-blutter.sh) kalau ada, selain itu capstone sistem.
# lib64 di kebanyakan Linux, lib di sebagian build & macOS.
CAPLIB=""
for d in "$BW/capstone-prefix/lib64" "$BW/capstone-prefix/lib"; do
  [ -d "$d" ] && { CAPLIB="$d"; break; }
done

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
unzip -o -q "$APK" 'lib/*' -d "$TMP" || true
LIBS=""
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  if [ -f "$TMP/lib/$abi/libapp.so" ]; then LIBS="$TMP/lib/$abi"; break; fi
done
[ -n "$LIBS" ] || { echo "BUKAN app Flutter (tak ada libapp.so di ABI mana pun) — Blutter tak berlaku."; exit 2; }
echo "  ABI: $(basename "$LIBS")"

echo "Blutter berjalan (bisa beberapa menit)…"
cd "$BW"
LOG="$(mktemp)"; trap 'rm -rf "$TMP" "$LOG"' EXIT
# LD_LIBRARY_PATH (Linux) + DYLD_LIBRARY_PATH (macOS) agar capstone ketemu di dua OS
PKG_CONFIG_PATH="${CAPLIB:+$CAPLIB/pkgconfig:}${PKG_CONFIG_PATH:-}" \
LD_LIBRARY_PATH="${CAPLIB:+$CAPLIB:}${LD_LIBRARY_PATH:-}" DYLD_LIBRARY_PATH="${CAPLIB:+$CAPLIB:}${DYLD_LIBRARY_PATH:-}" \
  ./venv/bin/python blutter/blutter.py "$LIBS" "$OUT" 2>&1 | tee "$LOG"
# simpan versi Dart (dari stdout Blutter) utk ditampilkan di laporan.
# `|| true`: kalau baris "Dart version:" tak ada, grep exit 1 jangan sampai
# membunuh skrip (set -e) & membuang hasil RE yang sudah sukses.
dv="$(grep -oE 'Dart version: [0-9.]+' "$LOG" | head -1 | sed 's/Dart version: //' || true)"
[ -n "$dv" ] && [ -d "$OUT" ] && printf '%s' "$dv" > "$OUT/.dart_version"
echo
echo "  blutter-out: $OUT"
# Saran langkah berikutnya hanya saat dijalankan manual; kalau dipanggil dari
# `flutterscan --full`, cli.py sudah otomatis lanjut scan — jadi disembunyikan.
if [ -z "${FLUTTERSCAN_INTERNAL:-}" ]; then
  echo "  -> lanjut: cli.py \"$APK\" -b \"$OUT\""
fi
