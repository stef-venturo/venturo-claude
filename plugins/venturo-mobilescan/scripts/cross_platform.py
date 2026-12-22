"""App lintas platform (React Native, Cordova/Ionic/Capacitor, Xamarin/MAUI, Unity) dari nama file di APK.

Logika utama app seperti ini TIDAK ada di DEX/libapp.so, jadi skor dari bagian yang terbaca menyesatkan: APK-nya
tidak diberi skor, dengan alasan yang menyebut framework, letak kodenya, dan kenapa (FEI-143).
"""
from __future__ import annotations

# kunci -> (nama, letak kode utama, path penuh penanda, basename .so penanda)
FRAMEWORKS = {
    "react-native": ("React Native", "file JavaScript (assets/index.android.bundle)",
                     {"assets/index.android.bundle"},
                     {"libreactnativejni.so", "libreactnative.so", "libhermes.so", "libhermesvm.so", "libjscexecutor.so"}),
    "cordova": ("Cordova/Ionic/Capacitor", "file HTML/JavaScript di folder assets/www atau assets/public",
                {"assets/www/cordova.js", "assets/public/cordova.js", "assets/capacitor.config.json"}, set()),
    "xamarin": ("Xamarin/.NET MAUI", "assembly C# (.dll) yang dijalankan runtime Mono",
                set(), {"libmonodroid.so", "libmonosgen-2.0.so", "libxamarin-app.so"}),
    "unity": ("Unity", "kode C# game yang dikompilasi ke libil2cpp.so atau .dll Mono",
              set(), {"libunity.so", "libil2cpp.so"}),
}


def detect(names: list[str]) -> list[str]:
    """Kunci FRAMEWORKS yang penandanya ada di daftar file APK, urut tetap."""
    paths = set(names)
    so = {n.rsplit("/", 1)[-1] for n in names if n.endswith(".so")}
    return [k for k, (_, _, files, libs) in FRAMEWORKS.items() if paths & files or so & libs]


def labels(keys: list[str]) -> list[str]:
    return [FRAMEWORKS[k][0] for k in keys]


def unscored_reason(keys: list[str], flutter: bool) -> str:
    """Alasan tanpa skor: framework, letak kode utamanya, kode apa yang dibaca scanner, dan risikonya."""
    where = "; ".join(FRAMEWORKS[k][1] for k in keys)
    reader = "kode Dart (libapp.so)" if flutter else "kode Kotlin/Java (DEX)"
    return (f"app dibuat dengan {' + '.join(labels(keys))}: logika utamanya ada di {where}, sedangkan scanner hanya "
            f"membaca {reader}; skor dari bagian yang terbaca bisa terlihat aman padahal sebagian besar app belum diperiksa")


def _selfcheck() -> None:
    assert detect(["assets/index.android.bundle", "classes.dex"]) == ["react-native"]
    assert detect(["lib/arm64-v8a/libreactnative.so"]) == ["react-native"], "RN 0.76+"
    assert detect(["lib/arm64-v8a/libhermes.so"]) == ["react-native"], "bundle bernama lain (Expo/kustom) + Hermes"
    assert detect(["assets/public/cordova.js"]) == ["cordova"], "Capacitor"
    assert detect(["lib/x86/libmonodroid.so"]) == ["xamarin"]
    assert detect(["lib/arm64-v8a/libil2cpp.so", "lib/arm64-v8a/libunity.so"]) == ["unity"]
    assert detect(["lib/arm64-v8a/libflutter.so", "lib/arm64-v8a/libapp.so", "assets/www/index.html",
                   "classes.dex"]) == [], "Flutter/native biasa"
    reason = unscored_reason(["unity"], flutter=True)
    assert "Unity" in reason and "libil2cpp.so" in reason and "Dart" in reason, reason
    print("cross_platform selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
