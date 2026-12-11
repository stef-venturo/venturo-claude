#!/usr/bin/env bash
# Pasang Blutter untuk `cli.py --full`. Aman diulang: langkah yang sudah beres dilewati.
#
# Kenapa clone FORK (stef-venturo/blutter), bukan upstream worawit/blutter:
#   upstream belum me-merge dukungan Dart 3.13 (PR #229) dan perbaikan include capstone,
#   jadi app Flutter baru gagal dibongkar. Fork = upstream + dua perbaikan itu, dan di sini
#   DIKUNCI ke satu commit (BLUTTER_REF) supaya yang ter-clone selalu kode yang sudah diuji.
#   Kalau upstream sudah merge, ganti BLUTTER_REPO/BLUTTER_REF ke upstream.
#
# Aturan: tanpa sudo (paket sistem yang kurang hanya DICETAK perintah pasangnya), tidak
# menimpa/menghapus folder yang sudah ada, semua terpasang di BLUTTER_WORK saja.
# Windows: jalankan di WSL (Ubuntu 24.04+).
set -euo pipefail

BW="${BLUTTER_WORK:-$HOME/.venturo/blutter-work}"
REPO="${BLUTTER_REPO:-https://github.com/stef-venturo/blutter.git}"
REF="${BLUTTER_REF:-443f0ac0dce4a045c4ecaeb9da05992d0bc4826d}"
CAPSTONE_TAG="5.0.6"
MIN_GCC=13   # syarat Blutter (C++20 <format>); Ubuntu 22.04 = gcc 11, tidak cukup

ok()  { echo "[✓] $*"; }
die() { echo "[✗] $*" >&2; exit 1; }

install_hint() {
  if [ "$(uname -s)" = Darwin ]; then
    echo "  brew install cmake ninja pkg-config icu4c capstone"
    echo "  (macOS Ventura/Sonoma: tambah llvm@16. Jalur macOS belum diuji pengembang plugin.)"
    return
  fi
  . /etc/os-release 2>/dev/null || true
  case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*)
      echo "  sudo apt install git cmake ninja-build build-essential pkg-config libicu-dev python3-venv unzip"
      echo "  (butuh gcc >= $MIN_GCC: Ubuntu 24.04+ / Debian 13+)" ;;
    *" fedora "*|*" rhel "*)
      echo "  sudo dnf install git cmake ninja-build gcc-c++ pkgconf-pkg-config libicu-devel unzip" ;;
    *" arch "*)
      echo "  sudo pacman -S --needed git cmake ninja base-devel pkgconf icu unzip" ;;
    *)
      echo "  pasang: git cmake ninja pkg-config, kompiler C++ (gcc >= $MIN_GCC), ICU (dev), python3-venv, unzip" ;;
  esac
}

# ---------- 1. prasyarat sistem ----------
missing=()
for c in git python3 cmake ninja pkg-config unzip; do
  command -v "$c" >/dev/null || missing+=("$c")
done
command -v pkg-config >/dev/null && ! pkg-config --exists icu-uc && missing+=("ICU (libicu-dev)")
python3 -c 'import venv, ensurepip' 2>/dev/null || missing+=("python3-venv")
if [ "$(uname -s)" != Darwin ]; then
  gcc_major="$(g++ -dumpversion 2>/dev/null | cut -d. -f1 || true)"
  [ "${gcc_major:-0}" -ge "$MIN_GCC" ] 2>/dev/null || missing+=("g++ >= $MIN_GCC (sekarang: ${gcc_major:-tidak ada})")
fi
if [ ${#missing[@]} -gt 0 ]; then
  echo "[✗] kurang: ${missing[*]}" >&2
  echo "Pasang dulu (butuh sudo, jalankan sendiri):" >&2
  install_hint >&2
  exit 1
fi
ok "prasyarat sistem"
mkdir -p "$BW"

# ---------- 2. capstone >= 5 ----------
if [ "${BLUTTER_BUILD_CAPSTONE:-0}" != 1 ] && pkg-config --atleast-version=5 capstone 2>/dev/null; then
  ok "capstone sistem $(pkg-config --modversion capstone)"
elif ls "$BW"/capstone-prefix/lib*/pkgconfig/capstone.pc >/dev/null 2>&1; then
  ok "capstone di $BW/capstone-prefix"
else
  # Ubuntu 24.04 masih capstone 4.x, jadi dibangun dari source ke prefix lokal (tanpa sudo).
  echo "capstone sistem >= 5 tidak ada/tidak dipakai; membangun $CAPSTONE_TAG ke $BW/capstone-prefix ..."
  src="$BW/capstone-src"
  log="$BW/capstone-build.log"
  [ -d "$src" ] || git -c advice.detachedHead=false clone -q --depth 1 -b "$CAPSTONE_TAG" \
    https://github.com/capstone-engine/capstone.git "$src"
  { cmake -S "$src" -B "$src/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
      -DCAPSTONE_BUILD_TESTS=OFF -DCAPSTONE_BUILD_CSTOOL=OFF -DCMAKE_INSTALL_PREFIX="$BW/capstone-prefix" \
    && cmake --build "$src/build" && cmake --install "$src/build"; } >"$log" 2>&1 \
    || die "build capstone gagal, lihat $log"
  ok "capstone $CAPSTONE_TAG dibangun di $BW/capstone-prefix"
fi

# ---------- 3. kode Blutter ----------
if [ -d "$BW/blutter" ]; then
  head="$(git -C "$BW/blutter" rev-parse HEAD 2>/dev/null || echo '?')"
  [ "$head" = "$REF" ] || echo "    catatan: $BW/blutter ada di commit $head, bukan $REF yang teruji. Tidak diubah."
  ok "blutter sudah ada di $BW/blutter"
else
  git clone -q "$REPO" "$BW/blutter"
  git -C "$BW/blutter" -c advice.detachedHead=false checkout -q "$REF"
  ok "blutter di-clone (commit ${REF:0:12})"
fi

# ---------- 4. venv Python ----------
# Siap = modul bisa di-import, bukan sekadar venv/bin/python ada: pip yang gagal di tengah
# (jaringan putus) meninggalkan venv kosong; dulu run berikutnya melewatinya lalu blutter error.
venv_ready() { "$BW/venv/bin/python" -c 'import elftools, requests' 2>/dev/null; }
if venv_ready; then
  ok "venv sudah ada (pyelftools, requests terpasang)"
else
  [ -x "$BW/venv/bin/python" ] || python3 -m venv "$BW/venv"
  "$BW/venv/bin/pip" install -q --disable-pip-version-check "pyelftools==0.33" "requests==2.34.2"
  venv_ready || die "pip install selesai tapi pyelftools/requests tetap tak bisa di-import"
  ok "venv + pyelftools, requests"
fi

echo
echo "Selesai. BLUTTER_WORK=$BW"
[ "$BW" = "$HOME/.venturo/blutter-work" ] || echo "Set di shell kamu: export BLUTTER_WORK=\"$BW\""
echo "Catatan: --full pertama untuk tiap versi Dart mengunduh + membangun Dart SDK (butuh internet,"
echo "di laptop pengembang ~3 menit, ~450 MB). Versi yang sama berikutnya langsung pakai hasil itu."
