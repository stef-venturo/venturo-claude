/**
 * Deterministic Non-AI Frida Script for Flutter Staging Labs (Android & iOS)
 * 1) Bypass BoringSSL ssl_verify_result on Android (libflutter.so) / iOS (Flutter.framework)
 * 2) Platform TLS fallbacks: Android TrustManagerImpl / iOS SecTrustEvaluate*
 * 3) Runtime storage observers: Android SharedPreferences & iOS NSUserDefaults
 *
 * Usage (staging / lab with authorization only):
 *   Android: frida -U -f <package_name> -l dynamic_scripts/frida/flutter_ssl_and_storage.js
 *   iOS    : frida -U -f <bundle_id> -l dynamic_scripts/frida/flutter_ssl_and_storage.js
 */

'use strict';

function logInfo(msg) {
  console.log('[flutter-sec-frida] ' + msg);
}

var SENSITIVE_STORAGE_KEY_RE = /token|jwt|auth|secret|session|pass|pin|bearer|api[_-]?key/i;

var hookedVerifyAddrs = {};
var sslVerifyOverrideLogged = false;

function logSslOverrideOnce() {
  if (!sslVerifyOverrideLogged) {
    sslVerifyOverrideLogged = true;
    logInfo('ssl_verify_override=active (verifikasi sertifikat TLS aktif & berhasil di-bypass)');
  }
}

function attachVerifyHook(address, label) {
  var key = address.toString();
  if (hookedVerifyAddrs[key]) {
    return 0;
  }
  hookedVerifyAddrs[key] = true;
  logInfo('Hook ssl_verify candidate at ' + address + ' (' + label + ')');
  Interceptor.attach(address, {
    onLeave: function (retval) {
      if (retval.isNull()) {
        // Force 1 (valid certificate) only when verification failed (0/null),
        // so unrelated truthy or pointer return values stay untouched.
        logSslOverrideOnce();
        retval.replace(0x1);
      }
    }
  });
  return 1;
}

function scanFlutterBoringSSL(mod, patterns) {
  var hooked = 0;
  var rxRanges = [];
  try {
    rxRanges = mod.enumerateRanges('r-x');
  } catch (e) {
    rxRanges = [{ base: mod.base, size: mod.size }];
  }
  patterns.forEach(function (pat) {
    rxRanges.forEach(function (r) {
      try {
        Memory.scanSync(r.base, r.size, pat).forEach(function (match) {
          hooked += attachVerifyHook(match.address, mod.name);
        });
      } catch (e) {
        logInfo('Pattern scan note: ' + e.message);
      }
    });
  });
  return hooked;
}

function isArm64Ret(w) {
  // RET, RETAA, RETAB — true function boundaries (not mid-function B branches)
  return w === 0xD65F03C0 || w === 0xD65F0BFF || w === 0xD65F0FFF;
}

function isArm64Terminator(w) {
  // RET, RETAA, RETAB, or unconditional B <imm>
  return isArm64Ret(w) || ((w >>> 26) === 0x05);
}

function isArm64Prologue(w) {
  // SUB SP, SP, #imm | STP x29, x30, [SP, #-imm]! | PACIBSP | STP Xn, Xm, [SP, #-imm]!
  return (
    ((w & 0xFF8003FF) >>> 0) === 0xD10003FF ||
    ((w & 0xFFE07FFF) >>> 0) === 0xA9807BFD ||
    w === 0xD503237F ||
    ((w & 0xFFC003E0) >>> 0) === 0xA98003E0
  );
}

function findEnclosingPrologue(insnAddr, rangeBase) {
  for (var b = 16; b <= 256; b++) {
    var cand = insnAddr.sub(b * 4);
    if (cand.compare(rangeBase.add(4)) < 0) {
      break;
    }
    var prevW = cand.sub(4).readU32();
    var curW = cand.readU32();
    if (isArm64Terminator(prevW) && isArm64Prologue(curW)) {
      return cand;
    }
  }
  return null;
}

// Fallback for modern Flutter builds with LLVM outlined prologues (-moutline):
// locate ssl_x509.cc string in .rodata -> ADRP+ADD xref -> enclosing function entry
// (including via outlined OPENSSL_PUT_ERROR helper stubs called with BL).
function hookFlutterBoringSSLByXref(mod) {
  if (Process.arch !== 'arm64') {
    return 0;
  }
  var roMatches = [];
  var strPatterns = [
    '73 73 6C 2F 73 73 6C 5F 78 35 30 39 2E 63 63 00', // "ssl/ssl_x509.cc\0"
    '73 73 6C 5F 78 35 30 39 2E 63 63 00'              // "ssl_x509.cc\0"
  ];
  mod.enumerateRanges('r--').forEach(function (r) {
    for (var p = 0; p < strPatterns.length; p++) {
      try {
        Memory.scanSync(r.base, r.size, strPatterns[p]).forEach(function (m) {
          var sAddr = m.address;
          // Walk back to start of C-string (preceding NUL byte)
          for (var back = 1; back <= 128; back++) {
            var cur = m.address.sub(back);
            if (cur.compare(r.base) < 0) {
              sAddr = r.base;
              break;
            }
            if (cur.readU8() === 0) {
              sAddr = cur.add(1);
              break;
            }
          }
          roMatches.push(sAddr);
        });
      } catch (e) {}
      if (roMatches.length > 0) {
        break;
      }
    }
  });
  if (roMatches.length === 0) {
    return 0;
  }

  var pageMask = ptr('0xfffffffffffff000');
  var hooked = 0;
  var stubTargets = [];
  var rxRanges = mod.enumerateRanges('r-x');

  rxRanges.forEach(function (r) {
    var chunkSize = 0x40000; // 256 KiB aligned chunks
    for (var off = 0; off < r.size; off += chunkSize) {
      var readLen = Math.min(chunkSize + 16, r.size - off);
      var bytes = r.base.add(off).readByteArray(readLen);
      if (!bytes) {
        continue;
      }
      var words = new Uint32Array(bytes);
      var limit = Math.min(chunkSize >>> 2, words.length);
      for (var i = 0; i < limit; i++) {
        var insn = words[i];
        if (((insn & 0x9F000000) >>> 0) !== 0x90000000) {
          continue;
        }
        var rd = insn & 0x1F;
        var imm21 = (((insn >>> 5) & 0x7FFFF) << 2) | ((insn >>> 29) & 0x3);
        if (imm21 & 0x100000) {
          imm21 -= 0x200000;
        }
        var insnAddr = r.base.add(off + i * 4);
        var targetPage = insnAddr.and(pageMask).add(imm21 * 4096);

        for (var sIdx = 0; sIdx < roMatches.length; sIdx++) {
          var sAddr = roMatches[sIdx];
          if (!targetPage.equals(sAddr.and(pageMask))) {
            continue;
          }
          var sLo = sAddr.and(0xFFF).toInt32();
          var expectedAdd = (0x91000000 | (rd << 5) | rd) >>> 0;
          for (var step = 1; step <= 4 && i + step < words.length; step++) {
            var nxt = words[i + step];
            if (((nxt & 0xFFC003FF) >>> 0) === expectedAdd && ((nxt >>> 10) & 0xFFF) === sLo) {
              // Check if xref lives in an outlined tiny error stub (< 16 insns after a RET boundary)
              var foundStub = false;
              for (var sb = 0; sb < 16; sb++) {
                var stubCand = insnAddr.sub(sb * 4);
                if (stubCand.compare(r.base.add(4)) < 0) {
                  break;
                }
                if (isArm64Ret(stubCand.sub(4).readU32())) {
                  stubTargets.push(stubCand);
                  foundStub = true;
                  break;
                }
              }
              if (!foundStub) {
                var enc = findEnclosingPrologue(insnAddr, r.base);
                if (enc) {
                  hooked += attachVerifyHook(enc, mod.name + ' ssl_x509.cc xref');
                }
              }
              break;
            }
          }
        }
      }
    }
  });

  // Resolve callers of outlined ssl_x509.cc error stubs even when direct xrefs matched
  // (e.g. ssl_crypto_x509_session_cache_objects matches directly while verify_cert_chain uses a stub).
  if (stubTargets.length > 0) {
    rxRanges.forEach(function (r) {
      var chunkSize = 0x40000;
      for (var off = 0; off < r.size; off += chunkSize) {
        var readLen = Math.min(chunkSize, r.size - off);
        var bytes = r.base.add(off).readByteArray(readLen);
        if (!bytes) {
          continue;
        }
        var words = new Uint32Array(bytes);
        for (var i = 0; i < words.length; i++) {
          var insn = words[i];
          if (((insn & 0xFC000000) >>> 0) !== 0x94000000) {
            continue;
          }
          var imm26 = insn & 0x03FFFFFF;
          if (imm26 & 0x02000000) {
            imm26 -= 0x04000000;
          }
          var blAddr = r.base.add(off + i * 4);
          var dest = blAddr.add(imm26 * 4);
          for (var t = 0; t < stubTargets.length; t++) {
            if (dest.equals(stubTargets[t])) {
              var callerFunc = findEnclosingPrologue(blAddr, r.base);
              if (callerFunc) {
                hooked += attachVerifyHook(callerFunc, mod.name + ' ssl_x509.cc stub caller');
              }
              break;
            }
          }
        }
      }
    });
  }
  return hooked;
}

// 1. Android BoringSSL ssl_verify_result hook (pattern scan + ssl_x509.cc xref fallback)
function hookFlutterBoringSSLAndroid() {
  var mod = Process.findModuleByName('libflutter.so');
  if (!mod) {
    return false;
  }
  logInfo('libflutter.so ditemukan di ' + mod.base + ' (size=' + mod.size + ', arch=' + Process.arch + ')');

  // Common ARM64 / x86_64 prologue patterns used by ssl_verify_peer_cert / ssl_crypto_x509_session_verify_cert_chain
  var patterns = Process.arch === 'x64'
    ? [
        '55 41 57 41 56 41 55 41 54 53 48 83 EC ?? 80 BF',
        '41 57 41 56 41 55 41 54 53 48 83 EC ?? 48 89 D3'
      ]
    : [
        'FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91',
        'FF 03 05 D1 F8 5F 01 A9 F6 57 02 A9 F4 4F 03 A9 FD 7B 04 A9 FD 03 01 91',
        'F6 57 BD A9 F4 4F 01 A9 FD 7B 02 A9 FD 83 00 91'
      ];
  var hooked = scanFlutterBoringSSL(mod, patterns);
  if (hooked === 0) {
    hooked = hookFlutterBoringSSLByXref(mod);
  }

  if (hooked === 0) {
    logInfo('Catatan: pattern/xref libflutter.so (' + Process.arch + ') tidak cocok; gunakan offset dari blutter_frida.js atau reFlutter.');
  }
  return hooked > 0;
}

function findExportCompat(moduleName, symbolName) {
  try {
    var mod = Process.findModuleByName(moduleName);
    if (mod && typeof mod.findExportByName === 'function') {
      return mod.findExportByName(symbolName);
    }
    if (typeof Module.findGlobalExportByName === 'function') {
      return Module.findGlobalExportByName(symbolName);
    }
    if (typeof Module.findExportByName === 'function') {
      return Module.findExportByName(moduleName, symbolName);
    }
  } catch (e) {}
  return null;
}

function getAndroidApiLevelNative() {
  try {
    var fnPtr = findExportCompat('libc.so', '__system_property_get');
    if (!fnPtr) {
      return 0;
    }
    var sysPropGet = new NativeFunction(fnPtr, 'int', ['pointer', 'pointer']);
    var nameBuf = Memory.allocUtf8String('ro.build.version.sdk');
    var valBuf = Memory.alloc(92);
    var n = sysPropGet(nameBuf, valBuf);
    if (n > 0) {
      return parseInt(valBuf.readUtf8String(n), 10) || 0;
    }
  } catch (e) {}
  return 0;
}

// 2. Android Java SSL + SharedPreferences runtime observer
function hookAndroidJavaLayer() {
  var apiLevel = getAndroidApiLevelNative();
  if (apiLevel >= 35) {
    // Frida Java.use ART hook triggers SIGSEGV under Android 15+ PAC / ART switch interpreter.
    // Native libflutter.so BoringSSL hook + adb --pull-adb handle Flutter TLS and storage safely.
    logInfo('Android API ' + apiLevel + ' terdeteksi: melewati hook Java ART (gunakan --pull-adb & System CA jika perlu).');
    return false;
  }
  if (typeof Java === 'undefined' || !Java.available) {
    return false;
  }
  Java.perform(function () {
    // Bypass TrustManagerImpl (Android 7+)
    try {
      var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TrustManagerImpl.verifyChain.implementation = function (
        untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData
      ) {
        return untrustedChain;
      };
      logInfo('Java TrustManagerImpl.verifyChain hooked');
    } catch (e) {}

    // Observe SharedPreferences writes (detect plaintext tokens)
    try {
      var Editor = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
      Editor.putString.implementation = function (key, value) {
        var k = String(key);
        var v = value === null ? '' : String(value);
        if (SENSITIVE_STORAGE_KEY_RE.test(k) || v.indexOf('eyJ') === 0) {
          logInfo('[STORAGE-WRITE] key="' + k + '" len=' + v.length + ' is_jwt=' + (v.indexOf('eyJ') === 0));
        }
        return this.putString(key, value);
      };
      logInfo('SharedPreferences Editor.putString observer aktif');
    } catch (e) {}
  });
  return true;
}

// 3. iOS BoringSSL Flutter.framework hook (ARM64)
function hookFlutterBoringSSLIOS() {
  var mod = Process.findModuleByName('Flutter');
  if (!mod) {
    var mods = Process.enumerateModules();
    for (var i = 0; i < mods.length; i++) {
      if (/Flutter(\.framework)?\/Flutter$/i.test(mods[i].path)) {
        mod = mods[i];
        break;
      }
    }
  }
  if (!mod) {
    return false;
  }
  logInfo('Flutter iOS framework ditemukan di ' + mod.base + ' (size=' + mod.size + ')');

  // Common ARM64 Mach-O prologue patterns for BoringSSL ssl_crypto_x509_session_verify_cert_chain
  var hooked = scanFlutterBoringSSL(mod, [
    'FF C3 01 D1 F8 5F 04 A9 F6 57 05 A9 F4 4F 06 A9 FD 7B 07 A9 FD C3 01 91',
    'FF 83 01 D1 FA 67 01 A9 F8 5F 02 A9 F6 57 03 A9 F4 4F 04 A9 FD 7B 05 A9 FD 43 01 91',
    'F8 5F BC A9 F6 57 01 A9 F4 4F 02 A9 FD 7B 03 A9 FD C3 00 91'
  ]);
  if (hooked === 0) {
    hooked = hookFlutterBoringSSLByXref(mod);
  }
  if (hooked === 0) {
    logInfo('Catatan: pattern/xref Flutter iOS tidak cocok; sesuaikan offset via nm/otool/Ghidra bila perlu.');
  }
  return hooked > 0;
}

// 4. iOS ObjC Security + NSUserDefaults runtime observer
function hookIOSFoundationAndSecurity() {
  if (typeof ObjC === 'undefined' || !ObjC.available) {
    return false;
  }

  // Fallback SecTrustEvaluate / SecTrustEvaluateWithError bypass (iOS URLSession / native plugins)
  try {
    var secEval = findExportCompat('Security', 'SecTrustEvaluate');
    if (secEval) {
      Interceptor.attach(secEval, {
        onEnter: function (args) {
          this.resultPtr = args[1];
        },
        onLeave: function (retval) {
          var origTrust = (this.resultPtr && !this.resultPtr.isNull()) ? this.resultPtr.readU32() : 0;
          if (!retval.isNull() || (origTrust !== 1 && origTrust !== 4)) {
            logSslOverrideOnce();
          }
          if (this.resultPtr && !this.resultPtr.isNull()) {
            // kSecTrustResultProceed = 1
            this.resultPtr.writeU32(1);
          }
          retval.replace(0); // errSecSuccess
        }
      });
      logInfo('iOS SecTrustEvaluate hooked');
    }
  } catch (e) {}

  try {
    var secEvalErr = findExportCompat('Security', 'SecTrustEvaluateWithError');
    if (secEvalErr) {
      Interceptor.attach(secEvalErr, {
        onEnter: function (args) {
          this.errPtr = args[1];
        },
        onLeave: function (retval) {
          if (retval.isNull()) {
            logSslOverrideOnce();
          }
          if (this.errPtr && !this.errPtr.isNull()) {
            this.errPtr.writePointer(NULL);
          }
          retval.replace(0x1); // true
        }
      });
      logInfo('iOS SecTrustEvaluateWithError hooked');
    }
  } catch (e) {}

  // Observe NSUserDefaults plaintext writes
  try {
    var NSUserDefaults = ObjC.classes.NSUserDefaults;
    var setObjHook = NSUserDefaults['- setObject:forKey:'];
    Interceptor.attach(setObjHook.implementation, {
      onEnter: function (args) {
        var key = new ObjC.Object(args[3]).toString();
        var rawVal = args[2].isNull() ? '' : new ObjC.Object(args[2]).toString();
        if (SENSITIVE_STORAGE_KEY_RE.test(key) || rawVal.indexOf('eyJ') === 0) {
          logInfo('[STORAGE-WRITE-IOS] NSUserDefaults key="' + key + '" len=' + rawVal.length + ' is_jwt=' + (rawVal.indexOf('eyJ') === 0));
        }
      }
    });
    logInfo('iOS NSUserDefaults setObject:forKey: observer aktif');
  } catch (e) {}

  return true;
}

(function bootstrapHooks() {
  if (Process.platform === 'linux') {
    var androidHooked = false;
    var tryAndroid = function () {
      if (!androidHooked && hookFlutterBoringSSLAndroid()) {
        androidHooked = true;
      }
      return androidHooked;
    };

    try {
      var linker = Process.findModuleByName('linker64') || Process.findModuleByName('linker');
      if (linker) {
        linker.enumerateSymbols().forEach(function (sym) {
          if (sym.name.indexOf('do_dlopen') !== -1) {
            Interceptor.attach(sym.address, {
              onLeave: function () {
                tryAndroid();
              }
            });
          }
        });
      }
    } catch (e) {}

    var attempts = 0;
    var androidTimer = setInterval(function () {
      attempts += 1;
      if (tryAndroid() || attempts >= 240) {
        clearInterval(androidTimer);
      }
    }, 25);

    setTimeout(hookAndroidJavaLayer, 300);
  } else if (Process.platform === 'darwin') {
    setTimeout(function () {
      hookIOSFoundationAndSecurity();
      if (!hookFlutterBoringSSLIOS()) {
        setTimeout(hookFlutterBoringSSLIOS, 2500);
      }
    }, 200);
  } else {
    logInfo('Platform tidak dikenal untuk hook Flutter: ' + Process.platform);
  }
})();
