#!/usr/bin/env python3
"""Turn a raw ADT Pulse capture into sanitized test fixtures.

A capture is either a browser HAR file or a directory written by a capture
script: one JSON sidecar per response (method, url, status, timestamp, form,
body, and optionally content_type, request_headers and response_headers) next
to the body file it names. See DEVELOPMENT.md for the format and the workflow.

Raw captures hold session cookies and personal details. Keep them under
~/.local/share/adtpulse-captures/ (mode 700); this script refuses to read a
capture, a secrets file or a mapping file from inside a git checkout.

Commands:
    list CAPTURE                     show the responses in a capture
    extract CAPTURE --pick P=NAME    write sanitized fixtures, then leak-check them
    check FILE...                    leak-check fixtures that already exist

Run it with ``uv run python scripts/capture_to_fixture.py``.
"""

from __future__ import annotations

import re
import sys
import html
import json
import base64
import argparse
import binascii
import functools
import ipaddress
from pathlib import Path
from dataclasses import field, dataclass
from urllib.parse import quote, unquote, parse_qsl, quote_plus
from html.entities import html5
from collections.abc import Callable, Iterable

from pyadtpulse.pulse_connection_properties import PulseConnectionProperties

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "tests" / "data_files"
MIN_SECRET_LEN = 4

# Form fields and query parameters whose values are secret. Fixtures record
# POST field names only; these values are also replaced wherever they show up
# in a body and are looked for by the leak check.
SENSITIVE_NAME = re.compile(
    r"(?i)usr_?id|user(_?name|_?id)?|login(_?id|_?name)?|e-?mail|pass(word|wd)?|pwd"
    r"|fingerprint|sat|networkid|site_?id|account_?id|j?session_?id"
    r"|.*(token|csrf|secret|phone|serial).*"
)
# Headers whose values are secret. None of them reach a fixture.
SENSITIVE_HEADER = re.compile(r"(?i)(cookie|authorization|token|csrf|session|auth)")


# --------------------------------------------------------------------------
# Capture loading


@dataclass
class Exchange:
    """One request and its response, as captured."""

    index: int
    method: str
    url: str
    status: int
    timestamp: str
    body: str
    content_type: str = ""
    form: list[tuple[str, str]] = field(default_factory=list)
    query: list[tuple[str, str]] = field(default_factory=list)
    request_headers: list[tuple[str, str]] = field(default_factory=list)
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)

    @property
    def version(self) -> str | None:
        """Portal version from the request URL, e.g. 31.0.0-39."""
        return PulseConnectionProperties.split_versioned_url(self.url)[0]

    @property
    def path_and_query(self) -> str:
        """The URL after /myhome/<version>, query included."""
        return PulseConnectionProperties.split_versioned_url(self.url)[1]

    @property
    def path(self) -> str:
        """The URL after /myhome/<version>, without the query."""
        return self.path_and_query.split("?", 1)[0]

    @property
    def date(self) -> str:
        """Capture date (YYYY-MM-DD) from the timestamp."""
        m = re.match(r"\d{4}-\d{2}-\d{2}", self.timestamp)
        return m.group(0) if m else "unknown date"


def _pairs(value: object) -> list[tuple[str, str]]:
    """Read name/value pairs from a dict, a list of pairs or HAR name/value objects."""
    if not value:
        return []
    if isinstance(value, dict):
        return [(str(k), "" if v is None else str(v)) for k, v in value.items()]
    pairs = []
    for item in value:  # type: ignore[attr-defined]
        if isinstance(item, dict):
            pairs.append((str(item.get("name", "")), str(item.get("value", ""))))
        else:
            name, val = item
            pairs.append((str(name), str(val)))
    return pairs


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _query_of(url: str) -> list[tuple[str, str]]:
    query = url.split("?", 1)[1] if "?" in url else ""
    return parse_qsl(query.split("#", 1)[0], keep_blank_values=True)


def load_har(path: Path) -> list[Exchange]:
    """Load every entry of a HAR file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    exchanges = []
    for i, entry in enumerate(data["log"]["entries"]):
        req, resp = entry["request"], entry["response"]
        content = resp.get("content", {})
        text = content.get("text") or ""
        if content.get("encoding") == "base64":
            text = _decode(base64.b64decode(text))
        post = req.get("postData") or {}
        form = _pairs(post.get("params"))
        if not form and post.get("text") and "urlencoded" in post.get("mimeType", ""):
            form = parse_qsl(post["text"], keep_blank_values=True)
        cookies = [v for _, v in _pairs(req.get("cookies"))]
        cookies += [v for _, v in _pairs(resp.get("cookies"))]
        exchanges.append(
            Exchange(
                index=i,
                method=req.get("method", "GET"),
                url=req["url"],
                status=int(resp.get("status", 0)),
                timestamp=entry.get("startedDateTime", ""),
                body=text,
                content_type=content.get("mimeType", ""),
                form=form,
                query=_pairs(req.get("queryString")) or _query_of(req["url"]),
                request_headers=_pairs(req.get("headers")),
                response_headers=_pairs(resp.get("headers")),
                cookies=cookies,
            )
        )
    return exchanges


def load_dir(path: Path) -> list[Exchange]:
    """Load a scripted capture: JSON sidecars, each naming its body file."""
    sidecars = []
    for candidate in sorted(path.rglob("*.json")):
        try:
            meta = json.loads(candidate.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(meta, dict) and {"method", "url"} <= meta.keys():
            sidecars.append((candidate, meta))
    bodies = {(c.parent / str(m.get("body", ""))).resolve() for c, m in sidecars}
    exchanges = []
    for sidecar, meta in sidecars:
        if sidecar.resolve() in bodies:
            continue  # a JSON response body that happens to look like a sidecar
        missing = {"status", "timestamp", "body"} - meta.keys()
        if missing:
            raise SystemExit(f"{sidecar}: sidecar lacks {', '.join(sorted(missing))}")
        body_path = sidecar.parent / meta["body"]
        exchanges.append(
            Exchange(
                index=len(exchanges),
                method=meta["method"],
                url=meta["url"],
                status=int(meta["status"]),
                timestamp=str(meta["timestamp"]),
                body=_decode(body_path.read_bytes()),
                content_type=meta.get("content_type") or "",
                form=_pairs(meta.get("form")),
                query=_query_of(meta["url"]),
                request_headers=_pairs(meta.get("request_headers")),
                response_headers=_pairs(meta.get("response_headers")),
            )
        )
    return exchanges


def load_capture(path: Path) -> list[Exchange]:
    """Load a HAR file or a scripted-capture directory."""
    return load_dir(path) if path.is_dir() else load_har(path)


# --------------------------------------------------------------------------
# Dummy values


def _dummy_ip(n: int) -> str:
    nets = ("192.0.2", "198.51.100", "203.0.113")  # RFC 5737 documentation ranges
    net, host = divmod(n - 1, 254)
    return f"{nets[net % len(nets)]}.{host + 1}"


DUMMY: dict[str, Callable[[int], str]] = {
    "uuid": lambda n: f"00000000-0000-4000-8000-{n:012d}",
    "email": lambda n: f"user{n}@example.com",
    "networkid": lambda n: f"100000za{n:06d}",
    "mac": lambda n: "02:00:00:" + ":".join(f"{b:02x}" for b in n.to_bytes(3, "big")),
    "ip": _dummy_ip,
    "phone": lambda n: f"555-555-{100 + n:04d}",
    "serial": lambda n: f"SN000000{n:05d}",
    "token": lambda n: f"REDACTEDTOKEN{n:04d}",
    "person": lambda n: "Test User" if n == 1 else f"Test User {n}",
    "site": lambda n: "Test Site" if n == 1 else f"Test Site {n}",
    "secret": lambda n: f"redacted-{n}",
}


class Mapping:
    """Real value -> dummy, consistent across every fixture of a run.

    Pass --map to keep it in a file (in the private capture directory) so later
    runs reuse the same dummies.
    """

    def __init__(self) -> None:
        self.values: dict[str, tuple[str, str]] = {}  # real -> (kind, dummy)
        self.case_insensitive: set[str] = set()
        self.counters: dict[str, int] = {}

    @property
    def dummies(self) -> set[str]:
        """Every dummy handed out so far."""
        return {d for _, d in self.values.values()}

    def fixed(self, real: str, dummy: str, kind: str = "literal") -> None:
        """Map a real value to a chosen dummy."""
        self.values[real] = (kind, dummy)

    def dummy(self, kind: str, real: str) -> str:
        """Return the dummy for a real value, making one if it is new."""
        if real in self.values:
            return self.values[real][1]
        taken = self.dummies
        while True:
            n = self.counters.get(kind, 0) + 1
            self.counters[kind] = n
            candidate = DUMMY[kind](n)
            if candidate not in taken:
                break
        self.values[real] = (kind, candidate)
        return candidate

    def load(self, path: Path) -> None:
        """Read a mapping saved by an earlier run."""
        data = json.loads(path.read_text(encoding="utf-8"))
        for real, entry in data.get("values", {}).items():
            self.values[real] = (entry["kind"], entry["dummy"])
        self.counters.update(data.get("counters", {}))

    def save(self, path: Path) -> None:
        """Write the mapping, readable by its owner only."""
        data = {
            "values": {r: {"kind": k, "dummy": d} for r, (k, d) in self.values.items()},
            "counters": self.counters,
        }
        path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
        path.chmod(0o600)


def load_secrets(path: Path, mapping: Mapping) -> None:
    """Read a secrets file: a JSON object of real value -> dummy (or null).

    Use it for what no pattern can find: names, street addresses, zone names
    that say who lives where. Matching ignores case.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"{path}: expected a JSON object of real value -> dummy")
    for real, dummy in data.items():
        if not real:
            continue
        if dummy is None:
            mapping.dummy("secret", real)
        else:
            mapping.fixed(real, str(dummy))
        mapping.case_insensitive.add(real)


# --------------------------------------------------------------------------
# Detection


# An escape that ends in a letter or digit (%3D, %253D, \u003d, \x3d) ends the
# word before it, so a value glued to one, as in sat%3D<uuid>, still starts a
# word. Plain \b sees no boundary there.
_AFTER_ESCAPE = (
    r"(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f]{2})"
    r"|(?<=\\u[0-9A-Fa-f]{4})|(?<=\\x[0-9A-Fa-f]{2})"
)
START = rf"(?:(?<!\w)|{_AFTER_ESCAPE})"

_JS_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")


def decode_text(text: str) -> str:
    """Undo URL, HTML-entity and JSON/JavaScript escapes, nested up to four deep."""
    for _ in range(4):
        before = text
        text = _JS_ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), text)
        text = html.unescape(unquote(text.replace("\\/", "/")))
        if text == before:
            break
    return text


def _in_dummy_net(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return any(
        ip in ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
    )


def _ignore_ip(value: str, before: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True  # 999.1.2.3 is not an address
    if value.startswith(("255.", "0.")) or ip.is_loopback or _in_dummy_net(value):
        return True  # netmask, loopback, or already a dummy
    # A dotted firmware or hardware version, not an address.
    return bool(
        re.search(r"(?i)(version|firmware|ver\.?)(?:\W|<[^>]*>|&nbsp;){0,40}$", before)
    )


@dataclass
class Detector:
    """A pattern for one kind of identifying value."""

    kind: str
    pattern: re.Pattern[str]
    group: int = 0
    ignore: Callable[[str, str], bool] = lambda value, before: False


DETECTORS = [
    Detector(
        "uuid",
        re.compile(START + r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"),
    ),
    Detector(
        "email",
        re.compile(
            rf"(?:(?<![\w.+-])|{_AFTER_ESCAPE})[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{{2,}}\b"
        ),
        ignore=lambda v, b: v.lower().endswith(
            ("@example.com", "@example.org", "@example.net")
        ),
    ),
    Detector("networkid", re.compile(START + r"\d{6}[a-z]{2}\d{6}\b")),
    Detector("mac", re.compile(START + r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}\b")),
    Detector(
        "ip", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"), 0, _ignore_ip
    ),
    Detector(
        "phone",
        re.compile(
            r"(?<![\d-])(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}(?![\d-])"
        ),
        ignore=lambda v, b: bool(re.fullmatch(r"555-555-0\d{3}", v)),
    ),
    Detector(
        "serial",
        re.compile(
            r"(?i:serial\s*(?:number|no\.?|#)?)\s*:?\s*(?:<[^>]*>|&nbsp;|\s)*"
            r"([A-Za-z0-9]{6,})"
        ),
        1,
    ),
    Detector(
        "token",
        re.compile(
            r"(?i:(?:jsessionid|sessionid|token|csrf)['\"]?\s*[=:]\s*['\"]?|bearer\s+)"
            r"([A-Za-z0-9._~+/-]{16,}={0,2})"
        ),
        1,
        lambda v, b: bool(re.fullmatch(r"[0-9a-fA-F-]{36}", v)),  # left to uuid
    ),
]

# Portal markup that carries the site name or a person's name.
HARVESTERS = [
    (
        "site",
        re.compile(
            r"<title>\s*ADT Pulse\(TM\) Interactive Solutions - [^<]*? - "
            r"([^<]+?)\s*</title>"
        ),
    ),
    ("site", re.compile(r'id="p_singlePremise"[^>]*>\s*([^<]+?)\s*<')),
    (
        "person",
        re.compile(
            r"Welcome,(?:&nbsp;|\s)*(?:</span>)?\s*(?:<a[^>]*>)?\s*([^<&]+?)\s*</?(?:a|span)"
        ),
    ),
    ("person", re.compile(r'title="Access my profile"[^>]*>\s*([^<]+?)\s*<')),
]


def classify(value: str) -> str | None:
    """Return the detector kind a whole value matches, if any."""
    for det in DETECTORS:
        if det.group == 0 and det.pattern.fullmatch(value):
            if not det.ignore(value, ""):
                return det.kind
    return None


def header_secrets(name: str, value: str) -> list[str]:
    """Secret values carried by one request or response header."""
    if not SENSITIVE_HEADER.search(name):
        return []
    if name.lower() == "cookie":
        return [part.partition("=")[2] for part in value.split(";")]
    if name.lower() == "set-cookie":
        return [value.split(";", 1)[0].partition("=")[2]]
    return [value]


def _looks_random(value: str) -> bool:
    """A cookie or header value worth hunting for, not a flag like `true`."""
    return len(value) >= 16 or (len(value) >= 8 and any(c.isdigit() for c in value))


def collect_secrets(exchanges: Iterable[Exchange], mapping: Mapping) -> set[str]:
    """Learn the secret values in a capture and map each to a dummy.

    Cookie, auth-header, sensitive form-field and query values, plus names the
    portal markup gives away. Returns the values that must never be written,
    including ones (passwords, cookies) that get a dummy only in case they
    turn up in a body.
    """
    secrets: set[str] = set()

    def add(value: str, default_kind: str) -> None:
        value = value.strip()
        if value.lower().startswith("bearer "):
            value = value[7:].strip()
        if len(value) < MIN_SECRET_LEN or value in mapping.dummies:
            return
        if default_kind == "token" and not _looks_random(value):
            return
        secrets.add(value)
        mapping.dummy(classify(value) or default_kind, value)

    for ex in exchanges:
        for name, value in ex.request_headers + ex.response_headers:
            for secret in header_secrets(name, value):
                add(secret, "token")
        for value in ex.cookies:
            add(value, "token")
        for name, value in ex.form + ex.query:
            if SENSITIVE_NAME.fullmatch(name):
                add(value, "secret")
        for kind, pattern in HARVESTERS:
            for m in pattern.finditer(ex.body):
                name = html.unescape(m.group(1)).strip()
                if len(name) >= 3 and name not in mapping.dummies:
                    secrets.add(name)
                    mapping.dummy(kind, name)
    return secrets


# --------------------------------------------------------------------------
# Replacement


def _b64(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


_ENTITY_NAMES: dict[str, list[str]] = {}
for _name, _char in html5.items():
    if len(_char) == 1:
        _ENTITY_NAMES.setdefault(_char, []).append(_name)


def _hex(digits: str) -> str:
    """A regex for hex digits in either case."""
    return "".join(f"[{d.upper()}{d.lower()}]" if d.isalpha() else d for d in digits)


def _char_forms(c: str) -> list[str]:
    """Regexes for every way one character may be written in a page."""
    utf8 = c.encode("utf-8")
    o = ord(c)
    forms = [
        re.escape(c),
        "".join("%" + _hex(f"{b:02X}") for b in utf8),
        "".join("%25" + _hex(f"{b:02X}") for b in utf8),
        f"&#0*{o};",
        f"&#[xX]0*{_hex(f'{o:X}')};",
    ]
    forms += ["&" + re.escape(name) for name in _ENTITY_NAMES.get(c, [])]
    if o < 0x10000:
        forms.append(r"\\u" + _hex(f"{o:04X}"))
    if o < 0x100:
        forms.append(r"\\x" + _hex(f"{o:02X}"))
    if c == " ":
        forms += [r"\+", "&nbsp;", "\xa0"]
    if c in "/\"'":
        forms.append(re.escape("\\" + c))
    return forms


@functools.lru_cache(maxsize=8192)
def encoded_pattern(real: str, ignore_case: bool) -> re.Pattern[str]:
    """Match a value however a page may write it.

    Each character may be raw, URL-encoded (once or twice), an HTML entity or
    a JSON/JavaScript escape, in any mix.
    """
    parts = []
    for c in real:
        cases = {c, c.lower(), c.upper()} if ignore_case else {c}
        forms = [f for x in sorted(cases) if len(x) == 1 for f in _char_forms(x)]
        parts.append("(?:" + "|".join(dict.fromkeys(forms)) + ")")
    left = START if re.match(r"\w", real) else ""
    right = r"(?!\w)" if re.search(r"\w$", real) else ""
    return re.compile(left + "".join(parts) + right)


def _js_escape(dummy: str) -> str:
    return "".join(
        c if c.isalnum() or c in " ._-" else f"\\u{ord(c):04x}" for c in dummy
    )


def _html_escape(dummy: str, nbsp: bool) -> str:
    escaped = html.escape(dummy)
    return escaped.replace(" ", "&nbsp;") if nbsp else escaped


# (how a match shows its encoding, how to write the dummy the same way), in order.
_ENCODERS: list[tuple[re.Pattern[str], Callable[[str, bool, bool], str]]] = [
    (
        re.compile(r"%25[0-9A-Fa-f]{2}"),
        lambda d, p, n: quote(quote(d, safe=""), safe=""),
    ),
    (
        re.compile(r"%[0-9A-Fa-f]{2}"),
        lambda d, p, n: quote_plus(d, safe="") if p else quote(d, safe=""),
    ),
    (re.compile(r"\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}"), lambda d, p, n: _js_escape(d)),
    (re.compile(r"\\"), lambda d, p, n: json.dumps(d)[1:-1].replace("/", "\\/")),
    (
        re.compile(r"&(?:#\d+|#[xX][0-9A-Fa-f]+|\w+);"),
        lambda d, p, n: _html_escape(d, n),
    ),
]


def encode_like(sample: str, real: str, dummy: str) -> str:
    """The dummy, written in the encoding the real value had in sample."""
    plus = "+" in sample and "+" not in real  # a space written as +
    nbsp = "&nbsp;" in sample
    for shows, encode in _ENCODERS:
        if shows.search(sample):
            return encode(dummy, plus, nbsp)
    return dummy.replace(" ", "+") if plus else dummy


def _literal_pattern(text: str, ignore_case: bool) -> re.Pattern[str]:
    left = START if re.match(r"\w", text) else ""
    right = r"(?!\w)" if re.search(r"\w$", text) else ""
    return re.compile(
        left + re.escape(text) + right, re.IGNORECASE if ignore_case else 0
    )


B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class Report:
    """What a run replaced: kind -> dummy -> occurrences."""

    counts: dict[str, dict[str, int]] = field(default_factory=dict)

    def add(self, kind: str, dummy: str) -> None:
        """Count one replacement."""
        self.counts.setdefault(kind, {}).setdefault(dummy, 0)
        self.counts[kind][dummy] += 1

    def lines(self) -> list[str]:
        """Human-readable summary, dummies only."""
        out = []
        for kind in sorted(self.counts):
            dummies = self.counts[kind]
            total = sum(dummies.values())
            shown = ", ".join(sorted(dummies)[:6]) + (
                " ..." if len(dummies) > 6 else ""
            )
            out.append(
                f"  {kind}: {len(dummies)} value(s), {total} occurrence(s) -> {shown}"
            )
        return out


class Sanitizer:
    """Replaces every known and detected identifying value in a text."""

    def __init__(self, mapping: Mapping, report: Report | None = None) -> None:
        self.mapping = mapping
        self.report = report or Report()

    def _literals(self, text: str) -> str:
        for real in sorted(self.mapping.values, key=len, reverse=True):
            kind, dummy = self.mapping.values[real]
            if len(real) < MIN_SECRET_LEN and real not in self.mapping.case_insensitive:
                continue
            ci = real in self.mapping.case_insensitive

            def sub(
                m: re.Match[str], kind: str = kind, real: str = real, dummy: str = dummy
            ) -> str:
                self.report.add(kind, dummy)
                return encode_like(m.group(0), real, dummy)

            text = encoded_pattern(real, ci).sub(sub, text)

            def sub_b64(_m: re.Match[str], kind: str = kind, dummy: str = dummy) -> str:
                self.report.add(kind, dummy)
                return _b64(dummy)

            text = _literal_pattern(_b64(real), False).sub(sub_b64, text)
        return text

    def _learn_encoded(self, text: str) -> None:
        """Map values that only a decoded view shows (sat%3D<uuid>, x%40y.com).

        The literal pass then replaces them in whatever encoding they have.
        """
        plain = decode_text(text)
        if plain == text:
            return
        for det in DETECTORS:
            for m in det.pattern.finditer(plain):
                value = m.group(det.group)
                before = plain[max(0, m.start() - 60) : m.start(det.group)]
                if len(value) < MIN_SECRET_LEN or value in self.mapping.dummies:
                    continue
                if not det.ignore(value, before):
                    self.mapping.dummy(det.kind, value)

    def _detectors(self, text: str) -> str:
        for det in DETECTORS:

            def sub(m: re.Match[str], det: Detector = det) -> str:
                value = m.group(det.group)
                before = m.string[max(0, m.start() - 60) : m.start(det.group)]
                if value in self.mapping.dummies or det.ignore(value, before):
                    return m.group(0)
                dummy = self.mapping.dummy(det.kind, value)
                self.report.add(det.kind, dummy)
                start = m.start(det.group) - m.start()
                end = m.end(det.group) - m.start()
                whole = m.group(0)
                return whole[:start] + dummy + whole[end:]

            text = det.pattern.sub(sub, text)
        return text

    def _base64(self, text: str) -> str:
        def sub(m: re.Match[str]) -> str:
            decoded = _b64_text(m.group(0))
            if decoded is None:
                return m.group(0)
            cleaned = self._literals(self._detectors(decoded))
            return _b64(cleaned) if cleaned != decoded else m.group(0)

        return B64_TOKEN.sub(sub, text)

    def clean(self, text: str) -> str:
        """Return the text with every identifying value replaced."""
        # Detectors first, so a structured value such as an email address is
        # replaced whole before a name inside it is.
        text = self._detectors(text)
        self._learn_encoded(text)
        return self._literals(self._base64(text))


def _b64_text(token: str) -> str | None:
    """Decode a base64 token that holds printable UTF-8 text, else None."""
    if len(token) % 4:
        return None
    try:
        decoded = base64.b64decode(token, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return decoded if decoded.isprintable() and len(decoded) >= 3 else None


# --------------------------------------------------------------------------
# Leak check


@dataclass
class Leak:
    """A real value still present in an output file."""

    file: str
    line: int
    kind: str
    hint: str

    def __str__(self) -> str:
        """Location, kind and a masked hint, never the value itself."""
        return f"{self.file}:{self.line}: {self.kind} {self.hint}"


def _mask(value: str) -> str:
    return f"'{value[:2]}...' ({len(value)} chars)"


def _known_leaks(
    name: str, text: str, reals: dict[str, str], mapping: Mapping
) -> list[Leak]:
    """Known real values in a text, in any encoding, plain or inside base64."""
    plain = decode_text(text)
    decoded = [
        (m.start(), d) for m in B64_TOKEN.finditer(text) if (d := _b64_text(m.group(0)))
    ]
    leaks = []
    for real, kind in reals.items():
        ci = real in mapping.case_insensitive
        pattern = _literal_pattern(real, ci)
        hits = [
            (_line(text, m.start()), "")
            for found in (
                encoded_pattern(real, ci),
                _literal_pattern(_b64(real), False),
            )
            for m in found.finditer(text)
        ]
        if not hits and plain != text:  # encoded deeper than one pattern reaches
            hits = [
                (_line(plain, m.start()), " (encoded)") for m in pattern.finditer(plain)
            ]
        hits += [
            (_line(text, pos), " inside base64")
            for pos, d in decoded
            if pattern.search(d)
        ]
        leaks += [Leak(name, line, kind, _mask(real) + note) for line, note in hits]
    return leaks


def _unmapped_leaks(name: str, text: str, skip: set[str]) -> list[Leak]:
    """Real-looking values no mapping covers, in the text or its decoded copy."""
    plain = decode_text(text)
    views = [("", text)] + ([(" (encoded)", plain)] if plain != text else [])
    leaks = []
    reported: set[tuple[str, int]] = set()  # (value, line): the decoded copy
    for note, view in views:  # only adds what the text itself did not show
        for det in DETECTORS:
            for m in det.pattern.finditer(view):
                value = m.group(det.group)
                line = _line(view, m.start())
                before = view[max(0, m.start() - 60) : m.start(det.group)]
                if value in skip or (value, line) in reported:
                    continue
                if det.ignore(value, before):
                    continue
                reported.add((value, line))
                leaks.append(
                    Leak(name, line, f"unreplaced {det.kind}", _mask(value) + note)
                )
    return leaks


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def find_leaks(
    outputs: dict[str, str], mapping: Mapping, secrets: Iterable[str] = ()
) -> list[Leak]:
    """Find real values left in the outputs.

    Looks for every value the mapping knows (and every extra secret) raw,
    URL-encoded, HTML-escaped and JSON-escaped, in any mix and nested, and
    inside base64 tokens. Then runs the detectors, on the text and on a fully
    decoded copy of it, for anything real-looking that no mapping covers.
    """
    reals: dict[str, str] = {r: k for r, (k, _) in mapping.values.items()}
    for s in secrets:
        reals.setdefault(s, "secret")
    reals = {r: k for r, k in reals.items() if len(r) >= MIN_SECRET_LEN}
    skip = mapping.dummies | set(reals)  # dummies, and reals reported above
    leaks: list[Leak] = []
    for name, text in outputs.items():
        leaks += _known_leaks(name, text, reals, mapping)
        leaks += _unmapped_leaks(name, text, skip)
    return sorted(leaks, key=lambda leak: (leak.file, leak.line))


# --------------------------------------------------------------------------
# Fixture writing


def _is_markup(ex: Exchange) -> bool:
    ctype = ex.content_type.lower()
    if "html" in ctype or "xml" in ctype:
        return True
    return not ctype and ex.body.lstrip().startswith("<")


def provenance(ex: Exchange, sanitizer: Sanitizer) -> list[str]:
    """Lines describing where a fixture came from, already sanitized."""
    lines = [
        f"Captured from the ADT Pulse portal, version {ex.version or 'unversioned'},"
        f" on {ex.date}.",
        f"Request: {ex.method} {sanitizer.clean(ex.path_and_query)} -> {ex.status}",
    ]
    if ex.form:
        lines.append("POST fields: " + ", ".join(name for name, _ in ex.form))
    lines.append(
        "Sanitized by scripts/capture_to_fixture.py: names, addresses, IDs and"
        " tokens are dummy values."
    )
    return lines


def render_fixture(ex: Exchange, sanitizer: Sanitizer) -> tuple[str, str | None]:
    """Return (fixture body, sidecar text or None)."""
    body = sanitizer.clean(ex.body)
    lines = provenance(ex, sanitizer)
    if not _is_markup(ex):
        return body, "\n".join(lines) + "\n"
    comment = "<!-- " + "\n     ".join(lines).replace("--", "- -") + " -->\n"
    m = re.match(r"\s*(<\?xml[^>]*>\s*)?(<!DOCTYPE[^>]*>\s*)?", body, re.IGNORECASE)
    head = m.group(0) if m and m.group(0).strip() else ""
    if head and not head.endswith("\n"):
        head += "\n"
    return head + comment + body[len(m.group(0)) if head else 0 :], None


# --------------------------------------------------------------------------
# Guards


def git_root(path: Path) -> Path | None:
    """The git checkout containing path, if any."""
    for parent in [path.resolve(), *path.resolve().parents]:
        if (parent / ".git").exists():
            return parent
    return None


def refuse_in_repo(path: Path, what: str) -> None:
    """Exit if a private file sits inside a git checkout."""
    root = git_root(path)
    if root is not None:
        raise SystemExit(
            f"refusing to read {what} {path}: it is inside the git checkout {root}."
            " Keep raw captures and mappings under ~/.local/share/adtpulse-captures/."
        )


def warn_permissions(path: Path) -> None:
    """Warn when a capture is readable by other users."""
    target = path if path.is_dir() else path.parent
    if target.stat().st_mode & 0o077:
        print(
            f"warning: {target} is readable by other users; chmod 700 it.",
            file=sys.stderr,
        )


# --------------------------------------------------------------------------
# Commands


def _matches(ex: Exchange, wanted: str) -> bool:
    if "?" in wanted:
        return ex.path_and_query == wanted or ex.path_and_query.endswith(
            "/" + wanted.lstrip("/")
        )
    wanted = "/" + wanted.lstrip("/")
    return ex.path == wanted or ex.path.endswith(wanted)


def select(exchanges: list[Exchange], spec: str) -> Exchange:
    """Pick one exchange: an index from `list`, or a path with an optional @N."""
    if spec.isdigit():
        for ex in exchanges:
            if ex.index == int(spec):
                return ex
        raise SystemExit(f"no entry {spec} in the capture")
    path, _, nth = spec.partition("@")
    found = [ex for ex in exchanges if _matches(ex, path)]
    if not found:
        raise SystemExit(f"no request for {path} in the capture")
    if nth:
        if not nth.isdigit() or int(nth) >= len(found):
            raise SystemExit(f"{spec}: only {len(found)} match(es), counting from 0")
        return found[int(nth)]
    if len(found) > 1:
        listing = ", ".join(f"#{ex.index} ({ex.method} {ex.status})" for ex in found)
        raise SystemExit(
            f"{path} matches {len(found)} entries: {listing}. Pick one with"
            f" {path}@N or by its index."
        )
    return found[0]


def cmd_list(args: argparse.Namespace) -> int:
    """Print the capture's entries without any values."""
    refuse_in_repo(args.capture, "capture")
    for ex in load_capture(args.capture):
        names = ",".join(dict.fromkeys(name for name, _ in ex.query))
        query = f"?{names}" if names else ""
        print(
            f"{ex.index:4d}  {ex.method:6s} {ex.status:3d}  {ex.version or '-':12s}"
            f" {ex.path}{query}  [{ex.content_type or '?'}, {len(ex.body)} chars]"
        )
    return 0


def _load_private(args: argparse.Namespace, mapping: Mapping) -> None:
    for attr, what in (("secrets", "secrets file"), ("map", "mapping file")):
        path = getattr(args, attr)
        if path is not None:
            refuse_in_repo(path, what)
    if args.map is not None and args.map.exists():
        mapping.load(args.map)
    if args.secrets is not None:
        load_secrets(args.secrets, mapping)


def cmd_extract(args: argparse.Namespace) -> int:
    """Write sanitized fixtures for the picked entries, then leak-check them."""
    refuse_in_repo(args.capture, "capture")
    warn_permissions(args.capture)
    exchanges = load_capture(args.capture)
    mapping = Mapping()
    _load_private(args, mapping)
    secrets = collect_secrets(exchanges, mapping)
    # Learn every detectable value in the capture first, so the leak check
    # knows values that only appear in entries that were not picked.
    learner = Sanitizer(mapping)
    for ex in exchanges:
        if _is_markup(ex) or "json" in ex.content_type.lower():
            learner.clean(ex.body)
    report = Report()
    sanitizer = Sanitizer(mapping, report)

    picks = []
    for spec in args.pick:
        where, sep, name = spec.rpartition("=")
        if not sep or not where or not name or "/" in name:
            raise SystemExit(f"--pick {spec}: expected PATH=FILENAME")
        picks.append((select(exchanges, where), name))

    outputs: dict[str, str] = {}
    for ex, name in picks:
        body, sidecar = render_fixture(ex, sanitizer)
        outputs[name] = body
        if sidecar is not None:
            outputs[name + ".meta.txt"] = sidecar

    leaks = find_leaks(outputs, mapping, secrets)
    if leaks:
        print("Leak check FAILED; nothing written:", file=sys.stderr)
        for leak in leaks:
            print(f"  {leak}", file=sys.stderr)
        return 1

    args.out.mkdir(parents=True, exist_ok=True)
    existing = [n for n in outputs if (args.out / n).exists()]
    if existing and not args.force:
        raise SystemExit(
            f"{', '.join(existing)} already exist in {args.out}; pass --force"
        )
    for name, text in outputs.items():
        (args.out / name).write_text(text, encoding="utf-8")
        print(f"wrote {args.out / name}")
    if args.map is not None:
        mapping.save(args.map)
    print("Replaced:")
    for line in report.lines() or ["  nothing"]:
        print(line)
    print(f"Leak check passed: none of {len(mapping.values)} known real values remain.")
    print("Review the fixture diff before committing.")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Leak-check existing fixture files."""
    mapping = Mapping()
    _load_private(args, mapping)
    outputs = {str(p): p.read_text(encoding="utf-8") for p in args.files}
    leaks = find_leaks(outputs, mapping)
    for leak in leaks:
        print(leak)
    print(
        f"Leak check {'FAILED' if leaks else 'passed'}: {len(leaks)} finding(s) in"
        f" {len(outputs)} file(s)."
    )
    return 1 if leaks else 0


def build_parser() -> argparse.ArgumentParser:
    """The command-line interface."""
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n", 1)[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("list", help="show the responses in a capture")
    p.add_argument("capture", type=Path, help="HAR file or scripted-capture directory")
    p.set_defaults(func=cmd_list)

    private = argparse.ArgumentParser(add_help=False)
    private.add_argument(
        "--secrets",
        type=Path,
        help="JSON object of real value -> dummy (or null) for names and addresses",
    )
    private.add_argument(
        "--map",
        type=Path,
        help="JSON mapping file kept between runs so dummies stay consistent",
    )

    p = sub.add_parser("extract", parents=[private], help="write sanitized fixtures")
    p.add_argument("capture", type=Path, help="HAR file or scripted-capture directory")
    p.add_argument(
        "--pick",
        action="append",
        required=True,
        metavar="PATH=FILENAME",
        help="entry to keep: a path such as history/history.jsp (with @N to pick"
        " the Nth match) or an index from `list`; repeatable",
    )
    p.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output directory")
    p.add_argument("--force", action="store_true", help="overwrite existing fixtures")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("check", parents=[private], help="leak-check fixture files")
    p.add_argument("files", type=Path, nargs="+")
    p.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the command line."""
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
