"""Urutan versi Maven (port ComparableVersion Maven 3.9), dipakai mencocokkan rentang OSV ekosistem Maven.

Aturan yang penting untuk celah library Android:
- alpha < beta < milestone < rc < snapshot < rilis < sp < qualifier lain (mis. `-android`, `-jre`).
  Jadi `1.0.0-alpha02` lebih lama dari `1.0.0`, dan `32.0.0-android` lebih baru dari `32.0.0`.
- Bagian angka dibandingkan sebagai angka (`1.10` > `1.9`), angka nol di belakang diabaikan (`1.0` = `1`).
- Huruf `a`/`b`/`m` tepat sebelum angka = alpha/beta/milestone (`1.0b2` = `1.0-beta-2`).
"""
from __future__ import annotations

import re

_QUALIFIERS = ("alpha", "beta", "milestone", "rc", "snapshot", "", "sp")
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}
_SHORT = {"a": "alpha", "b": "beta", "m": "milestone"}
_RELEASE_RANK = str(_QUALIFIERS.index(""))
# versi yang bukan satu nilai pasti: rentang Maven, dinamis Gradle, variabel / interpolasi
_NOT_EXACT = re.compile(r"[\[\]()+,$*{}\s]|^latest\.", re.I)
_VALID = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-_]{0,63}$")


def is_exact(v: str | None) -> bool:
    """Versi literal yang bisa dibandingkan (bukan `1.+`, `[1,2)`, `$ver`, `latest.release`, atau kosong)."""
    return bool(v) and not _NOT_EXACT.search(v) and bool(_VALID.match(v)) and v[0].isdigit()


def _qualifier_rank(q: str) -> str:
    q = _ALIASES.get(q, q)
    return str(_QUALIFIERS.index(q)) if q in _QUALIFIERS else f"{len(_QUALIFIERS)}-{q}"


class _Str(str):
    """Penanda item qualifier (beda dari angka)."""


def _item(tok: str, followed_by_digit: bool):
    if tok.isdigit():
        return int(tok)
    tok = _SHORT.get(tok, tok) if followed_by_digit and len(tok) == 1 else tok
    return _Str(tok)


def _is_null(x) -> bool:
    if isinstance(x, int):
        return x == 0
    if isinstance(x, _Str):
        return _qualifier_rank(x) == _RELEASE_RANK
    return len(x) == 0


def _normalize(items: list) -> list:
    """Buang item "nol" (0, rilis, list kosong) dari ujung; sub-list berisi dilompati, berhenti di item lain
    (ListItem.normalize Maven: `1.0.0-alpha1` = `1-alpha1`)."""
    for i in range(len(items) - 1, -1, -1):
        if _is_null(items[i]):
            del items[i]
        elif not isinstance(items[i], list):
            break
    return items


def parse(version: str) -> list:
    """Versi -> list bersarang: `.` memisah item, `-` dan peralihan angka/huruf membuka sub-list."""
    v = version.lower()
    root: list = []
    stack = [root]

    def push(tok, followed_by_digit: bool = False, sub: bool = False) -> None:
        stack[-1].append(_item(tok, followed_by_digit) if tok else 0)
        if sub:
            new: list = []
            stack[-1].append(new)
            stack.append(new)

    start, digit = 0, False
    for i, ch in enumerate(v):
        if ch in ".-":
            push(v[start:i], sub=ch == "-")
            start = i + 1
        elif ch.isdigit() != digit and i > start:   # peralihan huruf <-> angka membuka sub-list
            push(v[start:i], followed_by_digit=ch.isdigit(), sub=True)
            start = i
        if ch not in ".-":
            digit = ch.isdigit()
    if start < len(v):
        push(v[start:])
    for lst in reversed(stack):
        _normalize(lst)
    return root


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


def _cmp_int(a: int, b) -> int:
    if b is None or isinstance(b, int):
        return _sign(a - (b or 0))
    return 1   # angka lebih baru dari qualifier maupun sub-list


def _cmp_str(a: str, b) -> int:
    if b is None or isinstance(b, _Str):
        ra, rb = _qualifier_rank(a), _qualifier_rank(b if b is not None else "")
        return (ra > rb) - (ra < rb)
    return -1   # qualifier lebih lama dari angka dan sub-list


def _cmp_list(a: list, b) -> int:
    if b is None:
        return _cmp(a[0], None) if a else 0
    if not isinstance(b, list):
        return -1 if isinstance(b, int) else 1   # sub-list < angka, > qualifier
    for i in range(max(len(a), len(b))):
        r = _cmp(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
        if r:
            return r
    return 0


def _cmp(a, b) -> int:
    """Bandingkan dua item (int / _Str / list / None untuk "habis")."""
    if a is None:
        return -_cmp(b, None) if b is not None else 0
    if isinstance(a, int):
        return _cmp_int(a, b)
    return _cmp_str(a, b) if isinstance(a, _Str) else _cmp_list(a, b)


def compare(a: str, b: str) -> int:
    return _cmp(parse(a), parse(b))


class Key:
    """Kunci urut (dipakai `<`, `>=` di pencocokan rentang OSV)."""
    __slots__ = ("p",)

    def __init__(self, v: str):
        self.p = parse(v)

    def __lt__(self, o): return _cmp(self.p, o.p) < 0
    def __le__(self, o): return _cmp(self.p, o.p) <= 0
    def __gt__(self, o): return _cmp(self.p, o.p) > 0
    def __ge__(self, o): return _cmp(self.p, o.p) >= 0
    def __eq__(self, o): return _cmp(self.p, o.p) == 0
    __hash__ = None


def _selfcheck() -> None:
    order = ["1.0.0-alpha01", "1.0.0-alpha02", "1.0.0-alpha10", "1.0.0-beta01", "1.0.0-rc01",
             "1.0.0-SNAPSHOT", "1.0.0", "1.0.0-sp1", "1.0.0-android", "1.0.1", "1.9", "1.10"]
    for lo, hi in zip(order, order[1:]):
        assert compare(lo, hi) < 0 < compare(hi, lo), (lo, hi)
    for a, b in (("1.0", "1"), ("1.0.0", "1-ga"), ("1.0.0-alpha1", "1.0-alpha1"), ("1.0-1", "1-1"),
                 ("1.0.0-rc1", "1-rc1"), ("1.0-final", "1"), ("1.0b2", "1.0-beta-2"),
                 ("1.0RC1", "1.0-rc-1"), ("1.0-cr1", "1.0-rc1"), ("1.0.0.Final", "1.0.0")):
        assert compare(a, b) == 0, (a, b, parse(a), parse(b))
    # contoh nyata OSV Maven
    assert compare("31.1-jre", "32.0.0-android") < 0, "guava"
    assert compare("32.0.0-android", "32.0.0-jre") < 0, "qualifier tak dikenal: urut abjad"
    assert compare("1.15.3", "1.15.4") < 0 and compare("2.11.0", "2.7") > 0, "jsoup / commons-io"
    assert compare("1.78", "1.78.1") < 0 and compare("1.77", "1.78") < 0, "bouncycastle"
    assert compare("2.0.0-M1", "2.0.0") < 0, "milestone"
    for v in ("1.2.3", "1.0.0-alpha02", "32.0.0-android", "2.0.0-M1"):
        assert is_exact(v), v
    for v in ("1.+", "[1.0,2.0)", "$ver", "${ver}", "latest.release", "", None, "+", "abc", "1.0 2"):
        assert not is_exact(v), v
    print("maven_version selfcheck OK")


if __name__ == "__main__":
    _selfcheck()
