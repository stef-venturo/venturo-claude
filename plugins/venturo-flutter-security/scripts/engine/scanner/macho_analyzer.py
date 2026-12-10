"""Cross-platform Mach-O binary & native iOS plugin analyzer (LIEF + pure-Python fallback)."""

from __future__ import annotations

import plistlib
import re
import struct
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .common import Finding, ScanSummary

try:
    import lief  # type: ignore

    if hasattr(lief, "logging") and hasattr(lief.logging, "disable"):
        lief.logging.disable()
    HAS_LIEF = True
except Exception:
    lief = None  # type: ignore
    HAS_LIEF = False


FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
CPU_TYPE_ARM64 = 0x0100000C
MH_PIE = 0x200000

LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_NOTE = 0x31

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_ENTITLEMENTS = 5


@dataclass
class MachOInfo:
    engine: str
    is_pie: Optional[bool] = None
    has_stack_canary: bool = False
    crypt_id: Optional[int] = None
    has_dyld_chained_fixups: bool = False
    entitlements: Optional[dict] = None
    imported_symbols: List[str] = field(default_factory=list)
    all_symbols: List[str] = field(default_factory=list)
    objc_methods: List[str] = field(default_factory=list)
    objc_classes: List[str] = field(default_factory=list)
    cstrings: List[str] = field(default_factory=list)
    dart_note_owners: List[str] = field(default_factory=list)
    dart_snapshot_info: Dict[str, object] = field(default_factory=dict)


def _split_null_strings(raw: bytes, min_len: int = 3) -> List[str]:
    out: List[str] = []
    for chunk in raw.split(b"\x00"):
        if len(chunk) < min_len:
            continue
        try:
            text = chunk.decode("utf-8", errors="ignore").strip()
        except Exception:
            continue
        if text:
            out.append(text)
    return out


def parse_entitlements_from_superblob(cs_bytes: bytes) -> Optional[dict]:
    """Extract Apple embedded entitlements plist (0xfade7171) from CodeSignature SuperBlob."""
    if len(cs_bytes) < 12:
        return None
    cs_magic, cs_length, cs_count = struct.unpack(">III", cs_bytes[:12])
    if cs_magic != CSMAGIC_EMBEDDED_SIGNATURE or cs_count > 64:
        return None

    ent_offset: Optional[int] = None
    idx_pos = 12
    for _ in range(cs_count):
        if idx_pos + 8 > len(cs_bytes):
            break
        blob_type, blob_off = struct.unpack(">II", cs_bytes[idx_pos : idx_pos + 8])
        if blob_type == CSSLOT_ENTITLEMENTS:
            ent_offset = blob_off
            break
        idx_pos += 8

    if ent_offset is None:
        idx_pos = 12
        for _ in range(cs_count):
            if idx_pos + 8 > len(cs_bytes):
                break
            _, blob_off = struct.unpack(">II", cs_bytes[idx_pos : idx_pos + 8])
            if blob_off + 8 <= len(cs_bytes):
                cand_magic = struct.unpack(">I", cs_bytes[blob_off : blob_off + 4])[0]
                if cand_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                    ent_offset = blob_off
                    break
            idx_pos += 8

    if ent_offset is None or ent_offset + 8 > len(cs_bytes):
        return None

    blob_magic, blob_len = struct.unpack(">II", cs_bytes[ent_offset : ent_offset + 8])
    if blob_magic != CSMAGIC_EMBEDDED_ENTITLEMENTS or blob_len <= 8:
        return None
    plist_bytes = cs_bytes[ent_offset + 8 : ent_offset + blob_len]
    try:
        parsed = plistlib.loads(plist_bytes)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _extract_dart_snapshot_meta(raw_bytes: bytes, sym_offsets: Dict[str, int]) -> Dict[str, object]:
    """Read snapshot_hash & flags around _kDartVmSnapshotData if present in the binary."""
    info: Dict[str, object] = {}
    off = sym_offsets.get("_kDartVmSnapshotData") or sym_offsets.get("kDartVmSnapshotData")
    if off is not None and 0 <= off and off + 128 < len(raw_bytes):
        blob = raw_bytes[off + 20 : off + 280]
        m = re.search(rb"([a-f0-9]{32})\s*([^\x00]{0,200})\x00", blob)
        if m:
            info["snapshot_hash"] = m.group(1).decode("ascii", errors="ignore")
            raw_flags = m.group(2).decode("ascii", errors="ignore").strip()
            if raw_flags:
                info["flags"] = raw_flags.split()
    return info


def _analyze_with_lief(binary_path: Path, raw_bytes: bytes) -> Optional[MachOInfo]:
    if not HAS_LIEF or lief is None:
        return None
    try:
        fat = lief.MachO.parse(str(binary_path))
    except Exception:
        return None
    if not fat:
        return None

    # Prefer ARM64 slice if FatBinary contains multiple slices
    chosen = None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        for idx in range(len(fat)):
            cand = fat.at(idx)
            if chosen is None:
                chosen = cand
            cpu = getattr(cand.header, "cpu_type", None)
            if str(cpu).endswith("ARM64"):
                chosen = cand
                break
    if chosen is None:
        return None

    info = MachOInfo(
        engine="lief",
        is_pie=bool(getattr(chosen, "is_pie", False)),
        has_dyld_chained_fixups=bool(getattr(chosen, "has_dyld_chained_fixups", False)),
    )

    if getattr(chosen, "has_encryption_info", False) and chosen.encryption_info is not None:
        info.crypt_id = int(chosen.encryption_info.crypt_id)

    if getattr(chosen, "has_code_signature", False) and chosen.code_signature is not None:
        cs_raw = bytes(chosen.code_signature.content)
        info.entitlements = parse_entitlements_from_superblob(cs_raw)

    imp_set: Set[str] = set()
    for fn in getattr(chosen, "imported_functions", []):
        name = getattr(fn, "name", "")
        if name:
            imp_set.add(name)

    sym_set: Set[str] = set()
    sym_offsets: Dict[str, int] = {}
    for sym in getattr(chosen, "symbols", []):
        name = getattr(sym, "name", "")
        if not name:
            continue
        sym_set.add(name)
        if name in ("_kDartVmSnapshotData", "kDartVmSnapshotData"):
            try:
                off = chosen.virtual_address_to_offset(sym.value)
                if isinstance(off, int) and off >= 0:
                    sym_offsets[name] = off
            except Exception:
                pass

    info.imported_symbols = sorted(imp_set)
    info.all_symbols = sorted(sym_set)
    combined_syms = imp_set | sym_set
    info.has_stack_canary = any(
        s in combined_syms for s in ("___stack_chk_fail", "___stack_chk_guard", "__stack_chk_fail", "__stack_chk_guard")
    )

    for cmd in getattr(chosen, "commands", []):
        if isinstance(cmd, lief.MachO.NoteCommand):
            owner = getattr(cmd, "owner_str", "")
            if owner:
                info.dart_note_owners.append(str(owner))

    for sec in getattr(chosen, "sections", []):
        sec_name = getattr(sec, "name", "")
        if sec_name == "__cstring":
            info.cstrings.extend(_split_null_strings(bytes(sec.content), min_len=4))
        elif sec_name == "__objc_methname":
            info.objc_methods.extend(_split_null_strings(bytes(sec.content), min_len=2))
        elif sec_name == "__objc_classname":
            info.objc_classes.extend(_split_null_strings(bytes(sec.content), min_len=2))

    info.dart_snapshot_info = _extract_dart_snapshot_meta(raw_bytes, sym_offsets)
    return info


def _analyze_with_pure_python(raw_bytes: bytes) -> Optional[MachOInfo]:
    """Dependency-free 64-bit Mach-O parser fallback (Windows/Linux/macOS)."""
    if len(raw_bytes) < 32:
        return None

    offset = 0
    be_magic = struct.unpack(">I", raw_bytes[:4])[0]
    if be_magic in (FAT_MAGIC, FAT_CIGAM):
        is_fat_be = be_magic == FAT_MAGIC
        ep = ">" if is_fat_be else "<"
        nfat = struct.unpack(f"{ep}I", raw_bytes[4:8])[0]
        if nfat == 0 or nfat > 16 or 8 + nfat * 20 > len(raw_bytes):
            return None
        chosen_off: Optional[int] = None
        for i in range(nfat):
            base = 8 + i * 20
            cputype, _, slice_off, slice_sz, _ = struct.unpack(f"{ep}IIIII", raw_bytes[base : base + 20])
            if chosen_off is None:
                chosen_off = slice_off
            if cputype == CPU_TYPE_ARM64 and slice_off + slice_sz <= len(raw_bytes):
                chosen_off = slice_off
                break
        if chosen_off is None:
            return None
        offset = chosen_off

    if offset + 32 > len(raw_bytes):
        return None
    magic_le = struct.unpack("<I", raw_bytes[offset : offset + 4])[0]
    if magic_le != MH_MAGIC_64:
        return None

    _, _, _, _, ncmds, sizeofcmds, flags, _ = struct.unpack("<IIIIIIII", raw_bytes[offset : offset + 32])
    if ncmds > 4096 or offset + 32 + sizeofcmds > len(raw_bytes):
        return None

    info = MachOInfo(
        engine="macho-python (built-in)",
        is_pie=bool(flags & MH_PIE),
    )

    lc_pos = offset + 32
    text_vmaddr: Optional[int] = None
    text_fileoff: Optional[int] = None
    sym_offsets: Dict[str, int] = {}
    symtab_params: Optional[Tuple[int, int, int, int]] = None

    for _ in range(ncmds):
        if lc_pos + 8 > len(raw_bytes):
            break
        cmd, cmdsize = struct.unpack("<II", raw_bytes[lc_pos : lc_pos + 8])
        if cmdsize < 8 or lc_pos + cmdsize > len(raw_bytes):
            break

        if cmd == LC_SEGMENT_64 and lc_pos + 72 <= len(raw_bytes):
            segname = raw_bytes[lc_pos + 8 : lc_pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            vmaddr, _, fileoff, _, _, _, nsects, _ = struct.unpack(
                "<QQQQIIII", raw_bytes[lc_pos + 24 : lc_pos + 72]
            )
            if segname == "__TEXT":
                text_vmaddr = vmaddr
                text_fileoff = fileoff
            sec_pos = lc_pos + 72
            for _ in range(min(nsects, 256)):
                if sec_pos + 80 > lc_pos + cmdsize:
                    break
                sectname = raw_bytes[sec_pos : sec_pos + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                _, _, sec_size, sec_off, _ = struct.unpack("<16sQQII", raw_bytes[sec_pos + 16 : sec_pos + 56])
                if sec_size > 0 and offset + sec_off + sec_size <= len(raw_bytes):
                    sec_bytes = raw_bytes[offset + sec_off : offset + sec_off + sec_size]
                    if sectname == "__cstring":
                        info.cstrings.extend(_split_null_strings(sec_bytes, min_len=4))
                    elif sectname == "__objc_methname":
                        info.objc_methods.extend(_split_null_strings(sec_bytes, min_len=2))
                    elif sectname == "__objc_classname":
                        info.objc_classes.extend(_split_null_strings(sec_bytes, min_len=2))
                sec_pos += 80

        elif cmd == LC_CODE_SIGNATURE and lc_pos + 16 <= len(raw_bytes):
            dataoff, datasize = struct.unpack("<II", raw_bytes[lc_pos + 8 : lc_pos + 16])
            if offset + dataoff + datasize <= len(raw_bytes):
                info.entitlements = parse_entitlements_from_superblob(
                    raw_bytes[offset + dataoff : offset + dataoff + datasize]
                )

        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and lc_pos + 20 <= len(raw_bytes):
            _, _, crypt_id = struct.unpack("<III", raw_bytes[lc_pos + 8 : lc_pos + 20])
            info.crypt_id = int(crypt_id)

        elif cmd == LC_NOTE and lc_pos + 24 <= len(raw_bytes):
            owner = raw_bytes[lc_pos + 8 : lc_pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            if owner:
                info.dart_note_owners.append(owner)

        elif cmd == LC_SYMTAB and lc_pos + 24 <= len(raw_bytes):
            symoff, nsyms, stroff, strsize = struct.unpack("<IIII", raw_bytes[lc_pos + 8 : lc_pos + 24])
            symtab_params = (symoff, nsyms, stroff, strsize)

        lc_pos += cmdsize

    if symtab_params is not None:
        symoff, nsyms, stroff, strsize = symtab_params
        if offset + stroff + strsize <= len(raw_bytes) and offset + symoff + nsyms * 16 <= len(raw_bytes):
            strtab = raw_bytes[offset + stroff : offset + stroff + strsize]
            sym_set: Set[str] = set()
            for i in range(min(nsyms, 100000)):
                ent = offset + symoff + i * 16
                strx, n_type, _, _, n_value = struct.unpack("<IBBHQ", raw_bytes[ent : ent + 16])
                if strx < len(strtab):
                    end = strtab.find(b"\x00", strx)
                    name = strtab[strx : end if end != -1 else len(strtab)].decode("utf-8", errors="ignore")
                    if name:
                        sym_set.add(name)
                        if (
                            name in ("_kDartVmSnapshotData", "kDartVmSnapshotData")
                            and text_vmaddr is not None
                            and text_fileoff is not None
                            and n_value >= text_vmaddr
                        ):
                            sym_offsets[name] = offset + (n_value - text_vmaddr) + text_fileoff
            info.all_symbols = sorted(sym_set)
            info.imported_symbols = sorted(s for s in sym_set if s.startswith("_"))
            info.has_stack_canary = any(
                s in sym_set for s in ("___stack_chk_fail", "___stack_chk_guard", "__stack_chk_fail", "__stack_chk_guard")
            )

    info.dart_snapshot_info = _extract_dart_snapshot_meta(raw_bytes, sym_offsets)
    return info


def analyze_macho_binary(binary_path: Path) -> Optional[MachOInfo]:
    """Parse a Mach-O executable or framework binary using LIEF when available, else pure Python."""
    if not binary_path.exists() or not binary_path.is_file():
        return None
    raw_bytes = binary_path.read_bytes()
    info = _analyze_with_lief(binary_path, raw_bytes)
    if info is not None:
        return info
    return _analyze_with_pure_python(raw_bytes)


def audit_macho_binary(
    binary_path: Path,
    display_name: str,
    is_main_executable: bool,
    summary: ScanSummary,
    seen_keys: Set[Tuple[str, str, str]],
    include_low_signal: bool = True,
) -> Optional[MachOInfo]:
    """Run cross-platform hardening & native iOS plugin security checks on a Mach-O binary."""
    info = analyze_macho_binary(binary_path)
    if info is None:
        return None

    if info.engine not in summary.tools_used:
        summary.tools_used.append(info.engine)

    if is_main_executable:
        if info.crypt_id is not None:
            summary.metadata["macho_encrypted"] = info.crypt_id != 0

        if info.is_pie is False:
            summary.findings.append(
                Finding(
                    rule_id="IOS-NO-PIE",
                    title=f"Binary Tidak Dikompilasi dengan PIE ({display_name})",
                    severity="MEDIUM",
                    masvs="MASVS-RESILIENCE",
                    location=display_name,
                    description="Position Independent Executable (PIE) tidak aktif, melemahkan proteksi ASLR.",
                    evidence="MH_PIE flag absent",
                    recommendation="Aktifkan Generate Position-Dependent Code = NO di build settings Xcode.",
                    code_snippet=f"Mach-O ({display_name}): MH_PIE = false (ASLR tidak aktif)",
                )
            )

        if not info.has_stack_canary:
            summary.findings.append(
                Finding(
                    rule_id="IOS-NO-STACK-CANARY",
                    title=f"Stack Canary Tidak Terdeteksi ({display_name})",
                    severity="LOW",
                    masvs="MASVS-CODE",
                    location=display_name,
                    description="Simbol stack canary (___stack_chk_fail/guard) tidak terlihat pada binary.",
                    evidence=f"{display_name} (tanpa ___stack_chk_fail/guard)",
                    recommendation="Pastikan flag proteksi stack compiler (-fstack-protector-all) aktif pada kode native.",
                    code_snippet=f"Mach-O symbols ({display_name}): ___stack_chk_fail / ___stack_chk_guard tidak ditemukan",
                )
            )

    all_syms_and_imports = set(info.imported_symbols) | set(info.all_symbols)
    all_objc_classes = set(info.objc_classes)
    all_objc_methods = set(info.objc_methods)
    all_cstrings = set(info.cstrings)

    def _add_native_finding(
        rule_id: str,
        title: str,
        severity: str,
        masvs: str,
        description: str,
        evidence: str,
        recommendation: str,
        snippet: str,
    ) -> None:
        k = (rule_id, display_name, evidence)
        if k in seen_keys:
            return
        seen_keys.add(k)
        summary.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                masvs=masvs,
                location=display_name,
                description=description,
                evidence=evidence,
                recommendation=recommendation,
                code_snippet=snippet,
            )
        )

    # 1. Native SSL verification bypass selectors
    ssl_bypass_hits = sorted(
        m
        for m in (all_objc_methods | all_syms_and_imports)
        if any(
            pat in m
            for pat in (
                "allowsAnyHTTPSCertificateForHost",
                "setAllowsAnyHTTPSCertificate",
                "setAllowsInvalidSSLCertificates",
            )
        )
    )
    if ssl_bypass_hits:
        _add_native_finding(
            rule_id="IOS-NATIVE-SSL-BYPASS",
            title=f"Deteksi Bypass Validasi Sertifikat SSL di Binary Native ({display_name})",
            severity="HIGH",
            masvs="MASVS-NETWORK",
            description="Ditemukan method/selector native untuk mengabaikan validasi sertifikat HTTPS.",
            evidence=", ".join(ssl_bypass_hits[:5]),
            recommendation="Hapus bypass validasi sertifikat TLS dan gunakan validasi sertifikat standar atau SSL Pinning.",
            snippet="\n".join(f"ObjC/Symbol: {s}" for s in ssl_bypass_hits[:6]),
        )

    # 2. Deprecated UIWebView usage
    if "_OBJC_CLASS_$_UIWebView" in all_syms_and_imports or "UIWebView" in all_objc_classes:
        _add_native_finding(
            rule_id="IOS-NATIVE-UIWEBVIEW",
            title=f"Penggunaan UIWebView Usang Terdeteksi ({display_name})",
            severity="MEDIUM",
            masvs="MASVS-PLATFORM",
            description="UIWebView sudah usang dan memiliki isolasi proses serta kontrol keamanan lebih lemah dibanding WKWebView.",
            evidence="UIWebView",
            recommendation="Migrasikan penggunaan UIWebView pada plugin/kode native ke WKWebView.",
            snippet="Class/Symbol: _OBJC_CLASS_$_UIWebView",
        )

    # 3-6. Skip generic C/hash symbols on known third-party vendor SDK frameworks to prevent noise
    if include_low_signal:
        # 3. Weak cryptography APIs (MD5 / SHA1 / ECB)
        weak_crypto_syms = {"_CC_MD5", "_CC_MD5_Init", "_CC_SHA1", "_CC_SHA1_Init", "CC_MD5", "CC_SHA1"}
        weak_hits = sorted(s for s in all_syms_and_imports if s in weak_crypto_syms)
        if "kCCOptionECBMode" in (all_syms_and_imports | all_cstrings):
            weak_hits.append("kCCOptionECBMode")
        if weak_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-WEAK-CRYPTO",
                title=f"Algoritma Kriptografi Lemah (MD5/SHA1/ECB) di Plugin Native ({display_name})",
                severity="MEDIUM",
                masvs="MASVS-CRYPTO",
                description="Fungsi hash atau mode enkripsi lemah (MD5/SHA1/ECB) terdeteksi diimpor oleh biner native.",
                evidence=", ".join(weak_hits[:6]),
                recommendation="Ganti MD5/SHA1 dengan SHA-256+ dan hindari mode ECB (gunakan AES-GCM).",
                snippet="\n".join(f"Imported/Ref: {s}" for s in weak_hits[:6]),
            )

    # 4. Insecure Keychain accessibility (kSecAttrAccessibleAlways*)
    kc_hits = sorted(
        s
        for s in (all_syms_and_imports | all_cstrings)
        if s.lstrip("_").startswith("kSecAttrAccessibleAlways")
    )
    if kc_hits:
        _add_native_finding(
            rule_id="IOS-NATIVE-KEYCHAIN-ACCESSIBLE",
            title=f"Atribut Keychain Terlalu Longgar (kSecAttrAccessibleAlways) ({display_name})",
            severity="MEDIUM",
            masvs="MASVS-STORAGE",
            description="Item Keychain memakai kSecAttrAccessibleAlways sehingga tetap dapat dibaca saat perangkat terkunci.",
            evidence=", ".join(kc_hits[:4]),
            recommendation="Gunakan kSecAttrAccessibleWhenUnlockedThisDeviceOnly atau kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly.",
            snippet="\n".join(f"Keychain Const: {s}" for s in kc_hits[:4]),
        )

    if include_low_signal:
        # 5. Insecure PRNG (_rand / _srand / _random)
        prng_hits = sorted(s for s in all_syms_and_imports if s in ("_rand", "_srand", "_random"))
        if prng_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-INSECURE-RANDOM",
                title=f"Generator Angka Acak Tidak Kriptografis ({', '.join(prng_hits)}) ({display_name})",
                severity="LOW",
                masvs="MASVS-CRYPTO",
                description="Fungsi PRNG C standar (rand/random) tidak aman bila dipakai untuk token, kunci, atau OTP.",
                evidence=", ".join(prng_hits),
                recommendation="Gunakan SecRandomCopyBytes / CCRandomGenerateBytes untuk nilai acak sensitif.",
                snippet="\n".join(f"Imported: {s}" for s in prng_hits),
            )

        # 6. Banned / unsafe C buffer APIs
        banned_hits = sorted(
            s for s in all_syms_and_imports if s in ("_gets", "_strcpy", "_strcat", "_sprintf", "_vsprintf")
        )
        if banned_hits:
            _add_native_finding(
                rule_id="IOS-NATIVE-BANNED-API",
                title=f"Fungsi C Rawan Buffer Overflow ({', '.join(banned_hits[:4])}) ({display_name})",
                severity="LOW",
                masvs="MASVS-CODE",
                description="Fungsi string C tanpa batas panjang (strcpy/sprintf/gets) berisiko menyebabkan memory corruption.",
                evidence=", ".join(banned_hits[:6]),
                recommendation="Ganti dengan fungsi aman berbatas panjang (strlcpy, snprintf) di kode C/Objective-C.",
                snippet="\n".join(f"Imported: {s}" for s in banned_hits[:6]),
            )

    return info
