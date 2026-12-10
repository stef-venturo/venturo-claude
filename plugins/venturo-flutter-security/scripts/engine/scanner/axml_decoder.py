"""Pure-Python decoder for Android binary XML (AXML) inside APK archives."""

from __future__ import annotations

import struct
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional

CHUNK_AXML_FILE = 0x0003
CHUNK_RES_TABLE = 0x0002
CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_RES_PACKAGE = 0x0200
CHUNK_RES_TYPE = 0x0201
CHUNK_XML_START_NS = 0x0100
CHUNK_XML_END_NS = 0x0101
CHUNK_XML_START_ELEMENT = 0x0102
CHUNK_XML_END_ELEMENT = 0x0103
CHUNK_XML_CDATA = 0x0104

UTF8_FLAG = 1 << 8

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _read_i32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def _decode_length8(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first & 0x80:
        second = data[offset + 1]
        return ((first & 0x7F) << 8) | second, offset + 2
    return first, offset + 1


def _decode_length16(data: bytes, offset: int) -> tuple[int, int]:
    first = _read_u16(data, offset)
    if first & 0x8000:
        second = _read_u16(data, offset + 2)
        return ((first & 0x7FFF) << 16) | second, offset + 4
    return first, offset + 2


def _parse_string_pool(data: bytes, chunk_start: int) -> List[str]:
    header_size = _read_u16(data, chunk_start + 2)
    string_count = _read_u32(data, chunk_start + 8)
    flags = _read_u32(data, chunk_start + 16)
    strings_start = _read_u32(data, chunk_start + 20)
    is_utf8 = bool(flags & UTF8_FLAG)

    offsets_base = chunk_start + header_size
    pool_data_base = chunk_start + strings_start

    strings: List[str] = []
    for i in range(string_count):
        rel_off = _read_u32(data, offsets_base + i * 4)
        pos = pool_data_base + rel_off
        if is_utf8:
            _, pos = _decode_length8(data, pos)
            byte_len, pos = _decode_length8(data, pos)
            raw = data[pos : pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, pos = _decode_length16(data, pos)
            raw = data[pos : pos + char_len * 2]
            strings.append(raw.decode("utf-16le", errors="replace"))
    return strings


def _format_attr_value(
    strings: List[str], raw_idx: int, val_type: int, val_data: int
) -> str:
    if val_type == TYPE_STRING:
        if 0 <= val_data < len(strings):
            return strings[val_data]
    if 0 <= raw_idx < len(strings):
        return strings[raw_idx]
    if val_type == TYPE_INT_BOOLEAN:
        return "true" if val_data != 0 else "false"
    if val_type == TYPE_INT_DEC:
        signed = struct.unpack("<i", struct.pack("<I", val_data & 0xFFFFFFFF))[0]
        return str(signed)
    if val_type == TYPE_INT_HEX:
        return f"0x{val_data:08x}"
    if val_type == TYPE_REFERENCE:
        return f"@0x{val_data:08x}"
    if val_type == TYPE_ATTRIBUTE:
        return f"?0x{val_data:08x}"
    if val_type == TYPE_FLOAT:
        fval = struct.unpack("<f", struct.pack("<I", val_data & 0xFFFFFFFF))[0]
        return str(fval)
    if val_type == TYPE_NULL:
        return ""
    return str(val_data)


def decode_axml(data: bytes) -> ET.Element:
    """Decode Android binary XML bytes into an ElementTree root element.

    Falls back to standard XML parsing if input is already plain-text XML.
    """
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return ET.fromstring(data.decode("utf-8", errors="replace"))

    if len(data) < 8:
        raise ValueError("AXML buffer too short")

    file_type = _read_u16(data, 0)
    header_size = _read_u16(data, 2)
    if file_type != CHUNK_AXML_FILE:
        raise ValueError(f"Unsupported AXML magic: 0x{file_type:04x}")

    pos = header_size
    strings: List[str] = []
    ns_map: dict[str, str] = {}
    stack: List[ET.Element] = []
    root: Optional[ET.Element] = None

    while pos + 8 <= len(data):
        chunk_type = _read_u16(data, pos)
        chunk_header_size = _read_u16(data, pos + 2)
        chunk_size = _read_u32(data, pos + 4)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == CHUNK_STRING_POOL:
            strings = _parse_string_pool(data, pos)

        elif chunk_type == CHUNK_XML_START_NS:
            prefix_idx = _read_i32(data, pos + chunk_header_size)
            uri_idx = _read_i32(data, pos + chunk_header_size + 4)
            prefix = strings[prefix_idx] if 0 <= prefix_idx < len(strings) else ""
            uri = strings[uri_idx] if 0 <= uri_idx < len(strings) else ""
            if uri:
                ns_map[uri] = prefix

        elif chunk_type == CHUNK_XML_START_ELEMENT:
            body = pos + chunk_header_size
            ns_idx = _read_i32(data, body)
            name_idx = _read_i32(data, body + 4)
            attr_start = _read_u16(data, body + 8)
            attr_size = _read_u16(data, body + 10)
            attr_count = _read_u16(data, body + 12)

            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else f"tag_{name_idx}"
            if 0 <= ns_idx < len(strings) and strings[ns_idx]:
                ns_uri = strings[ns_idx]
                prefix = ns_map.get(ns_uri, "")
                tag = f"{prefix}:{elem_name}" if prefix else elem_name
            else:
                tag = elem_name

            attrs: dict[str, str] = {}
            attr_base = body + attr_start
            for i in range(attr_count):
                a_off = attr_base + i * attr_size
                if a_off + 20 > pos + chunk_size:
                    break
                a_ns_idx = _read_i32(data, a_off)
                a_name_idx = _read_i32(data, a_off + 4)
                a_raw_idx = _read_i32(data, a_off + 8)
                val_type = data[a_off + 15]
                val_data = _read_u32(data, a_off + 16)

                a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else f"attr_{a_name_idx}"
                if 0 <= a_ns_idx < len(strings) and strings[a_ns_idx]:
                    a_ns = strings[a_ns_idx]
                    prefix = ns_map.get(a_ns, "android" if a_ns == ANDROID_NS else "")
                    full_name = f"{prefix}:{a_name}" if prefix else a_name
                else:
                    full_name = a_name

                attrs[full_name] = _format_attr_value(strings, a_raw_idx, val_type, val_data)

            elem = ET.Element(tag, attrs)
            if stack:
                stack[-1].append(elem)
            else:
                root = elem
            stack.append(elem)

        elif chunk_type == CHUNK_XML_END_ELEMENT:
            if stack:
                stack.pop()

        pos += chunk_size

    if root is None:
        raise ValueError("No root XML element decoded from AXML")
    return root


def android_attr(elem: ET.Element, name: str) -> Optional[str]:
    """Read an Android attribute regardless of prefix style."""
    for candidate in (f"android:{name}", f"{{{ANDROID_NS}}}{name}", name):
        if candidate in elem.attrib:
            return elem.attrib[candidate]
    return None


def extract_arsc_strings(data: bytes) -> List[str]:
    """Extract global string-pool entries from a compiled Android resources.arsc binary."""
    if len(data) < 12 or _read_u16(data, 0) != CHUNK_RES_TABLE:
        return []
    header_size = _read_u16(data, 2)
    pos = header_size
    while pos + 8 <= len(data):
        chunk_type = _read_u16(data, pos)
        chunk_size = _read_u32(data, pos + 4)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break
        if chunk_type == CHUNK_STRING_POOL:
            try:
                return _parse_string_pool(data, pos)
            except Exception:
                return []
        pos += chunk_size
    return []


def resolve_arsc_resource_string(data: bytes, raw_ref: str) -> str:
    """Resolve an Android resource reference like '@0x7f10001e' from compiled resources.arsc."""
    ref = (raw_ref or "").strip()
    if not ref:
        return ""
    if not ref.startswith("@"):
        return ref
    hex_part = ref[1:].lower()
    if hex_part.startswith("0x"):
        hex_part = hex_part[2:]
    if not hex_part or any(ch not in "0123456789abcdef" for ch in hex_part):
        return ""

    res_id = int(hex_part, 16)
    pkg_id = (res_id >> 24) & 0xFF
    type_id = (res_id >> 16) & 0xFF
    entry_idx = res_id & 0xFFFF

    if len(data) < 12 or _read_u16(data, 0) != CHUNK_RES_TABLE:
        return ""

    pos = _read_u16(data, 2)
    global_pool: List[str] = []
    while pos + 8 <= len(data):
        chunk_type = _read_u16(data, pos)
        chunk_hdr = _read_u16(data, pos + 2)
        chunk_size = _read_u32(data, pos + 4)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break
        if chunk_type == CHUNK_STRING_POOL and not global_pool:
            try:
                global_pool = _parse_string_pool(data, pos)
            except Exception:
                return ""
        elif chunk_type == CHUNK_RES_PACKAGE and chunk_hdr >= 12 and pos + chunk_hdr <= pos + chunk_size:
            pid = _read_u32(data, pos + 8)
            if pid == pkg_id:
                sub = pos + chunk_hdr
                end_pkg = pos + chunk_size
                while sub + 8 <= end_pkg:
                    stype = _read_u16(data, sub)
                    shdr = _read_u16(data, sub + 2)
                    ssize = _read_u32(data, sub + 4)
                    if ssize < 8 or sub + ssize > end_pkg:
                        break
                    if stype == CHUNK_RES_TYPE and shdr >= 20 and sub + 20 <= sub + ssize:
                        tid = data[sub + 8]
                        entry_count = _read_u32(data, sub + 12)
                        entries_start = _read_u32(data, sub + 16)
                        if tid == type_id and entry_idx < entry_count:
                            idx_off = sub + shdr + entry_idx * 4
                            if idx_off + 4 <= sub + ssize:
                                e_off = _read_u32(data, idx_off)
                                if e_off != 0xFFFFFFFF:
                                    e_pos = sub + entries_start + e_off
                                    if e_pos + 16 <= sub + ssize:
                                        _esize = _read_u16(data, e_pos)
                                        eflags = _read_u16(data, e_pos + 2)
                                        if not (eflags & 0x0001):  # Not FLAG_COMPLEX
                                            v_pos = e_pos + 8
                                            v_type = data[v_pos + 3]
                                            v_data = _read_u32(data, v_pos + 4)
                                            if v_type == TYPE_STRING and 0 <= v_data < len(global_pool):
                                                return global_pool[v_data]
                    sub += ssize
        pos += chunk_size
    return ""


def extract_apk_app_label(apk_path: Path) -> str:
    """Extract human-readable application label from an APK without external build-tools."""
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                return ""
            root = decode_axml(zf.read("AndroidManifest.xml"))
            app_elem = root.find("application")
            if app_elem is None:
                return ""
            raw_label = (android_attr(app_elem, "label") or "").strip()
            if not raw_label:
                return ""
            if not raw_label.startswith("@"):
                return raw_label
            if "resources.arsc" in names:
                return resolve_arsc_resource_string(zf.read("resources.arsc"), raw_label)
    except Exception:
        return ""
    return ""
