"""Tests for scripts/capture_to_fixture.py on a synthetic capture.

Every "real" value here is made up and planted so the tests can prove the
sanitizer replaces or drops it. No data in this file comes from a real account.
"""

# The synthetic pages below keep portal markup on one line, as the portal does.
# ruff: noqa: E501

import re
import sys
import html
import json
import base64
import binascii
import importlib.util
from pathlib import Path
from urllib.parse import quote, unquote, quote_plus

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "capture_to_fixture.py"
_spec = importlib.util.spec_from_file_location("capture_to_fixture", SCRIPT)
assert _spec is not None and _spec.loader is not None
ctf = importlib.util.module_from_spec(_spec)
sys.modules["capture_to_fixture"] = ctf
_spec.loader.exec_module(ctf)

VERSION = "31.0.0-39"
BASE = f"https://portal.adtpulse.com/myhome/{VERSION}"

# Planted secrets, by what kind of value each stands for.
P = {
    "login": "plantina.smith@plantedmail.test",
    "password": "Hunter2Planted!",
    "fingerprint": "ZmluZ2VycHJpbnQtcGxhbnRlZC0xMjM0NQ==",
    "jsessionid": "A1B2C3D4E5F60718293A4B5C6D7E8F90",
    "bearer": "eyJplantedBearerToken1234567890",
    "sat": "7d1e3c55-9f2a-4b8e-a1c3-5d6e7f8091a2",
    "networkid": "123456ab654321",
    "site": "Smith & Jones Residence",
    "person": "Plantina",
    "email": "jones.planted@othermail.test",
    "phone": "(312) 555-7788",
    "lan_ip": "10.20.30.40",
    "wan_ip": "172.16.5.6",
    "mac": "a4:11:62:aa:bb:cc",
    "serial": "5U0PLANTED42",
    "street": "42 Planted Elm Street",
    "zone": "Emma Bedroom Window",
    "unpicked": "unpicked.only@hiddenmail.test",
}
# Kept as is: a dotted firmware version is not an IP address.
FIRMWARE = "9.4.0.32"

# Values that appear only in an encoded form, glued to the text before them
# (sat%3D<uuid>, sat\u003d<uuid>), so no pattern sees a word boundary. None of
# them is in a form field, a query or a header: only detection can find them.
E = {
    "sat_urlenc": "c4e1a2b3-5d6f-4a7b-9c8d-0e1f2a3b4c5d",
    "sat_urlenc_digit": "3a9f0c12-7b4e-4d21-8f6a-9b0c1d2e3f40",
    "sat_entity": "e8d7c6b5-a4f3-4e2d-9c1b-0a9f8e7d6c5b",
    "sat_json": "f0e1d2c3-b4a5-4968-8776-655443322110",
    "sat_double": "d1c2b3a4-9586-4776-8695-a4b3c2d1e0f9",
    "email_urlenc": "hidden.owner@encodedmail.test",
    "networkid_glued": "987654cd123456",
}

SECRETS_FILE = {P["street"]: "1 Example Road", P["zone"]: "Bedroom Window"}


def encodings(value: str) -> set[str]:
    """Every form a value could take in an output file."""
    return {
        value,
        value.lower(),
        html.escape(value),
        quote(value, safe=""),
        quote_plus(value, safe=""),
        base64.b64encode(value.encode()).decode(),
    }


def decoded(text: str) -> str:
    """Undo URL, HTML-entity and JSON escapes, however deeply nested."""
    for _ in range(4):
        before = text
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
        text = html.unescape(unquote(text.replace("\\/", "/")))
        if text == before:
            break
    return text


def entities(value: str) -> str:
    """Every character as a decimal HTML entity."""
    return "".join(f"&#{ord(c)};" for c in value)


def json_escaped(value: str) -> str:
    """Every non-alphanumeric character as a JSON unicode escape (Gson style)."""
    return "".join(c if c.isalnum() else f"\\u{ord(c):04x}" for c in value)


def modes_body() -> str:
    """A modes page holding planted values URL-encoded, entity-encoded and glued."""
    onclick = quote(
        f"href=rest/adt/mode&sat={E['sat_urlenc']}&nw={E['networkid_glued']}", safe=""
    )
    return f"""<!DOCTYPE html>
<html><head><title>ADT Pulse(TM) Interactive Solutions - Modes - {html.escape(P["site"])}</title></head>
<body>
<a href="changeMode.jsp?mode=2&amp;sat={E["sat_entity"]}&amp;networkid={P["networkid"]}">Away</a>
<input type="button" onclick="openDialog('summary/ShiftModeChangeServ?{onclick}')"/>
<input type="button" onclick="openDialog('x.jsp?a%3D1%26sat%3D{E["sat_urlenc_digit"]}%26nw%3D{P["networkid"]}')"/>
<a href="contact.jsp?to={quote(E["email_urlenc"], safe="")}&amp;phone={quote(P["phone"], safe="")}">Contact</a>
<a href="go.jsp?r={quote(quote(f"sat={E['sat_double']}&addr={P['street']}", safe=""), safe="")}">Go</a>
<a href="go.jsp?site={quote_plus(P["site"])}&amp;email={quote(P["email"])}">Site</a>
<p>{entities(P["person"])} at {entities(P["email"])}</p>
<p>{P["site"].replace("&", "&#38;")}</p>
<p>{P["email"].replace("@", "&#x40;")}</p>
</body></html>
"""


def modes_json_body() -> str:
    """A JSON response with Gson-style escapes and escaped slashes."""
    url = f"rest/adt/mode?sat={E['sat_json']}&networkid={P['networkid']}"
    return (
        "{"
        f'"href":"{json_escaped(url)}",'
        f'"link":"{url.replace("/", chr(92) + "/")}",'
        f'"zone":"{json_escaped(P["zone"])}",'
        f'"contact":"{json_escaped(P["email"])}"'
        "}"
    )


def summary_body() -> str:
    """Summary page carrying most of the planted values."""
    site = html.escape(P["site"])
    zone_b64 = base64.b64encode(P["zone"].encode()).decode()
    # A secret inside a longer base64 value, not the whole of it.
    blob = base64.b64encode(f"owner={P['email']};at={P['street']}".encode()).decode()
    return f"""<!DOCTYPE html>
<html lang="en_US" data-ok="true"><head>
<title>
  ADT Pulse(TM) Interactive Solutions - Summary - {site}
</title>
<script>var globalSAToken='{P["sat"]}';</script>
</head><body>
<div class="p_headerWelcomeStyle">
<span>Welcome,&nbsp;</span><a class="p_underlineLink" href="../system/myprofile.jsp">{P["person"]}</a>
<a id="p_signout1" href="/myhome/{VERSION}/access/signout.jsp?networkid={P["networkid"]}&partner=adt">Sign Out</a>
</div>
<span id="p_singlePremise">{site}</span>
<p>Contact: {P["email"]} or {P["phone"]}</p>
<p>Address: {html.escape(P["street"]).replace(" ", "&nbsp;")}</p>
<a href="map.jsp?addr={quote(P["street"])}">map</a>
<a href="/myhome/{VERSION}/summary/summary.jsp;jsessionid={P["jsessionid"]}">x</a>
<input type="button" id="security_button_0" onclick="setArmState('quickcontrol/armDisarm.jsp','Arming Away','0','2','false','href=rest/adt/ui/client/security/setArmState&armstate=off&arm=away&sat={P["sat"]}')"/>
<a href="javascript:historyLinkNavigation('{zone_b64}', 'device');"><strong>{P["zone"]}</strong></a>
<div data-state="{blob}"></div>
</body></html>
"""


def gateway_body() -> str:
    """Gateway page: serial, addresses, MAC, and a firmware version to keep."""
    return f"""<!DOCTYPE html>
<html><head><title>ADT Pulse(TM) Interactive Solutions - System - {html.escape(P["site"])}</title></head>
<body><table>
<tr><td>Serial Number:</td><td>{P["serial"]}</td></tr>
<tr><td>Firmware Version:</td><td>{FIRMWARE}</td></tr>
<tr><td>Broadband LAN IP Address:</td><td>{P["lan_ip"]}</td></tr>
<tr><td>Broadband WAN IP Address:</td><td>{P["wan_ip"]}</td></tr>
<tr><td>Broadband LAN MAC:</td><td>{P["mac"]}</td></tr>
<tr><td>Subnet mask:</td><td>255.255.255.0</td></tr>
<tr><td>Arm code:</td><td>sat={P["sat"]}</td></tr>
</table></body></html>
"""


def entries() -> list[dict]:
    """The capture, as (method, path, status, body, form, content type)."""
    return [
        {
            "method": "POST",
            "url": f"{BASE}/access/signin.jsp?e=ns&partner=adt",
            "status": 200,
            "body": '<html><body><input type="password" name="password">'
            + "Signed in as "
            + P["login"]
            + " with "
            + P["password"]
            + "</body></html>\n",
            "form": [
                ["usrId", P["login"]],
                ["password", P["password"]],
                ["fingerprint", P["fingerprint"]],
                ["loginType", "password"],
            ],
            "content_type": "text/html;charset=UTF-8",
            "set_cookie": f"JSESSIONID={P['jsessionid']}; Path=/; Secure; HttpOnly",
        },
        {
            "method": "GET",
            "url": f"{BASE}/summary/summary.jsp",
            "status": 200,
            "body": summary_body(),
            "content_type": "text/html",
        },
        {
            "method": "GET",
            "url": f"{BASE}/system/gateway.jsp?networkid={P['networkid']}",
            "status": 200,
            "body": gateway_body(),
            "content_type": "text/html",
        },
        {
            "method": "GET",
            "url": f"{BASE}/ajax/profile.json",
            "status": 200,
            "body": json.dumps({"email": P["email"], "phone": P["phone"]}),
            "content_type": "application/json",
        },
        {
            "method": "GET",
            "url": f"{BASE}/summary/summary.jsp",
            "status": 200,
            "body": summary_body(),
            "content_type": "text/html",
        },
        {
            "method": "GET",
            "url": f"{BASE}/system/myprofile.jsp",
            "status": 200,
            "body": f"<html><body>{P['unpicked']}</body></html>",
            "content_type": "text/html",
        },
        {
            "method": "GET",
            "url": f"{BASE}/system/modes.jsp",
            "status": 200,
            "body": modes_body(),
            "content_type": "text/html",
        },
        {
            "method": "GET",
            "url": f"{BASE}/ajax/modes.json",
            "status": 200,
            "body": modes_json_body(),
            "content_type": "application/json",
        },
    ]


def request_headers() -> list[dict]:
    """Request headers with a session cookie, a bearer token and flag cookies."""
    return [
        # lang and consent are flags, not secrets: their values stay in bodies.
        {
            "name": "Cookie",
            "value": f"JSESSIONID={P['jsessionid']}; lang=en_US; consent=true",
        },
        {"name": "Authorization", "value": f"Bearer {P['bearer']}"},
        {"name": "User-Agent", "value": "Mozilla/5.0"},
    ]


def write_har(directory: Path) -> Path:
    """Write the synthetic capture as a HAR file."""
    har_entries = []
    for e in entries():
        req = {
            "method": e["method"],
            "url": e["url"],
            "headers": request_headers(),
            "cookies": [{"name": "JSESSIONID", "value": P["jsessionid"]}],
            "queryString": [],
        }
        if e.get("form"):
            req["postData"] = {
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": n, "value": v} for n, v in e["form"]],
            }
        resp_headers = [{"name": "Content-Type", "value": e["content_type"]}]
        if e.get("set_cookie"):
            resp_headers.append({"name": "Set-Cookie", "value": e["set_cookie"]})
        har_entries.append(
            {
                "startedDateTime": "2026-11-30T05:12:00.123Z",
                "request": req,
                "response": {
                    "status": e["status"],
                    "headers": resp_headers,
                    "cookies": [],
                    "content": {
                        "mimeType": e["content_type"],
                        "text": base64.b64encode(e["body"].encode()).decode(),
                        "encoding": "base64",
                    },
                },
            }
        )
    path = directory / "capture.har"
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": har_entries}}))
    return path


def write_dir(directory: Path) -> Path:
    """Write the synthetic capture as a scripted-capture directory."""
    capture = directory / "scripted"
    capture.mkdir(mode=0o700)
    for i, e in enumerate(entries(), 1):
        ext = "json" if "json" in e["content_type"] else "html"
        body = f"{i:04d}-body.{ext}"
        (capture / body).write_text(e["body"])
        meta = {
            "method": e["method"],
            "url": e["url"],
            "status": e["status"],
            "timestamp": "2026-11-30T05:12:00Z",
            "form": e.get("form"),
            "body": body,
            "content_type": e["content_type"],
            "request_headers": {h["name"]: h["value"] for h in request_headers()},
            "response_headers": {"Set-Cookie": e["set_cookie"]}
            if e.get("set_cookie")
            else {},
        }
        (capture / f"{i:04d}-body.meta.json").write_text(json.dumps(meta))
    return capture


PICKS = [
    "access/signin.jsp=signin_ok.html",
    "summary/summary.jsp@0=summary_planted.html",
    "system/gateway.jsp=gateway_planted.html",
    "ajax/profile.json=profile.json",
]


ENCODED_PICKS = ["system/modes.jsp=modes_planted.html", "ajax/modes.json=modes.json"]


@pytest.fixture
def private(tmp_path: Path) -> Path:
    """A private directory (mode 700) holding the secrets file."""
    d = tmp_path / "private"
    d.mkdir(mode=0o700)
    (d / "secrets.json").write_text(json.dumps(SECRETS_FILE))
    return d


def extract(
    capture: Path, private: Path, out: Path, *extra: str, picks: list[str] = PICKS
) -> int:
    """Run `extract` on a capture with the standard picks."""
    argv = ["extract", str(capture), "--out", str(out)]
    argv += ["--secrets", str(private / "secrets.json")]
    for pick in picks:
        argv += ["--pick", pick]
    return ctf.main(argv + list(extra))


def read_outputs(out: Path) -> dict[str, str]:
    """Every file the run wrote, by name."""
    return {p.name: p.read_text() for p in sorted(out.iterdir())}


def test_every_planted_secret_is_replaced_or_dropped(private: Path, tmp_path: Path):
    """No planted value survives in any encoding; dummies and non-secrets do."""
    out = tmp_path / "out"
    assert extract(write_har(private), private, out) == 0
    outputs = read_outputs(out)
    assert set(outputs) == {
        "signin_ok.html",
        "summary_planted.html",
        "gateway_planted.html",
        "profile.json",
        "profile.json.meta.txt",
    }
    for name, value in P.items():
        for form in encodings(value):
            for fname, text in outputs.items():
                assert form not in text, f"{name} left in {fname}"
    everything = "\n".join(outputs.values())
    for token in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", everything):
        try:
            decoded = base64.b64decode(token, validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            continue
        for name, value in P.items():
            assert value not in decoded, f"{name} left inside base64"
    # Dummies stand in, in the repo's dummy style.
    assert "Test Site" in everything
    assert "Test User" in everything
    assert "1 Example Road" in everything or "1&nbsp;Example&nbsp;Road" in everything
    assert "192.0.2." in everything
    assert "@example.com" in everything
    assert "00000000-0000-4000-8000-" in everything
    assert base64.b64encode(b"Bedroom Window").decode() in everything
    # Not identifying, so kept.
    assert FIRMWARE in outputs["gateway_planted.html"]
    assert "255.255.255.0" in outputs["gateway_planted.html"]
    # loginType=password is not a secret, so the word survives.
    assert '<input type="password" name="password">' in outputs["signin_ok.html"]
    # Flag-like cookie values are not hunted down in bodies.
    assert '<html lang="en_US" data-ok="true">' in outputs["summary_planted.html"]


def test_header_records_version_date_request_and_field_names(
    private: Path, tmp_path: Path
):
    """The header comment records provenance but no form values."""
    out = tmp_path / "out"
    assert extract(write_har(private), private, out) == 0
    signin = (out / "signin_ok.html").read_text()
    header = signin.split("-->", 1)[0]
    assert signin.startswith("<!-- Captured from the ADT Pulse portal")
    assert f"version {VERSION}" in header
    assert "on 2026-11-30" in header
    assert "Request: POST /access/signin.jsp?e=ns&partner=adt -> 200" in header
    assert "POST fields: usrId, password, fingerprint, loginType" in header
    summary = (out / "summary_planted.html").read_text()
    assert summary.startswith("<!DOCTYPE html>\n<!-- Captured")
    gateway = (out / "gateway_planted.html").read_text()
    assert "Request: GET /system/gateway.jsp?networkid=100000za000001 -> 200" in gateway
    meta = (out / "profile.json.meta.txt").read_text()
    assert f"version {VERSION}" in meta
    assert json.loads((out / "profile.json").read_text())["email"].endswith(
        "@example.com"
    )


def test_same_real_value_gets_same_dummy_across_files_and_runs(
    private: Path, tmp_path: Path
):
    """One real value maps to one dummy, within a run and across runs."""
    har = write_har(private)
    mapfile = private / "map.json"
    out1 = tmp_path / "out1"
    assert extract(har, private, out1, "--map", str(mapfile)) == 0
    sat_dummy = ctf.Mapping()
    sat_dummy.load(mapfile)
    dummy = sat_dummy.values[P["sat"]][1]
    assert f"sat={dummy}" in (out1 / "summary_planted.html").read_text()
    assert f"sat={dummy}" in (out1 / "gateway_planted.html").read_text()
    assert mapfile.stat().st_mode & 0o777 == 0o600

    out2 = tmp_path / "out2"
    assert extract(har, private, out2, "--map", str(mapfile)) == 0
    assert read_outputs(out1) == read_outputs(out2)


def test_scripted_directory_gives_the_same_fixtures_as_the_har(
    private: Path, tmp_path: Path
):
    """A scripted capture and a HAR of the same traffic give the same fixtures."""
    out_har, out_dir = tmp_path / "har", tmp_path / "dir"
    assert extract(write_har(private), private, out_har) == 0
    assert extract(write_dir(private), private, out_dir) == 0
    assert read_outputs(out_har) == read_outputs(out_dir)


def test_leak_check_fails_when_a_secret_is_left_in(private: Path, tmp_path: Path):
    """`check` fails on each planted value put back into a fixture."""
    out = tmp_path / "out"
    mapfile = private / "map.json"
    assert extract(write_har(private), private, out, "--map", str(mapfile)) == 0
    check = ["check", "--map", str(mapfile), "--secrets", str(private / "secrets.json")]
    files = [str(p) for p in sorted(out.iterdir())]
    assert ctf.main(check + files) == 0

    gateway = out / "gateway_planted.html"
    clean = gateway.read_text()
    for planted in (
        P["networkid"],
        P["site"],
        P["zone"].upper(),  # secrets-file values match in any case
        base64.b64encode(P["street"].encode()).decode(),
        quote_plus(P["street"]),
    ):
        gateway.write_text(clean + planted)
        assert ctf.main(check + files) == 1, planted

    # Real-looking values nobody mapped are caught by pattern.
    gateway.write_text(clean + "new.person@realmail.test 8.8.4.4")
    assert ctf.main(["check", str(gateway)]) == 1


def test_leak_check_report_never_prints_the_value(
    private: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    """A leak report names the kind and place, not the value."""
    fixture = tmp_path / "f.html"
    fixture.write_text(f"<p>{P['email']}</p>")
    assert ctf.main(["check", str(fixture)]) == 1
    printed = capsys.readouterr().out
    assert "unreplaced email" in printed
    assert P["email"] not in printed


def test_extract_writes_nothing_when_the_leak_check_fails(
    private: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """With sanitizing disabled, the leak check stops the run before writing."""
    monkeypatch.setattr(ctf.Sanitizer, "clean", lambda self, text: text)
    out = tmp_path / "out"
    assert extract(write_har(private), private, out) == 1
    assert not out.exists()


def test_refuses_a_capture_inside_a_git_checkout(private: Path, tmp_path: Path):
    """A raw capture inside a git checkout is refused."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    har = write_har(repo)
    with pytest.raises(SystemExit, match="inside the git checkout"):
        extract(har, private, tmp_path / "out")
    with pytest.raises(SystemExit, match="inside the git checkout"):
        ctf.main(["list", str(har)])


def test_refuses_a_mapping_file_inside_a_git_checkout(private: Path, tmp_path: Path):
    """A mapping file (it holds real values) inside a checkout is refused."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(SystemExit, match="inside the git checkout"):
        extract(write_har(private), private, tmp_path / "out", "--map", str(repo / "m"))


def test_list_shows_paths_but_no_values(
    private: Path, capsys: pytest.CaptureFixture[str]
):
    """`list` shows paths and query names but no values."""
    assert ctf.main(["list", str(write_har(private))]) == 0
    printed = capsys.readouterr().out
    assert "/summary/summary.jsp" in printed
    assert "/system/gateway.jsp?networkid" in printed
    assert VERSION in printed
    for value in P.values():
        assert value not in printed


def test_ambiguous_pick_must_say_which(private: Path, tmp_path: Path):
    """A path matching two entries needs @N or an index."""
    har = write_har(private)
    argv = ["extract", str(har), "--out", str(tmp_path / "o")]
    with pytest.raises(SystemExit, match="matches 2 entries"):
        ctf.main([*argv, "--pick", "summary/summary.jsp=s.html"])
    assert ctf.main([*argv, "--pick", "4=s.html"]) == 0
    assert ctf.main([*argv, "--pick", "summary/summary.jsp@1=t.html"]) == 0


def test_existing_fixture_needs_force(private: Path, tmp_path: Path):
    """An existing fixture is overwritten only with --force."""
    out = tmp_path / "out"
    har = write_har(private)
    assert extract(har, private, out) == 0
    with pytest.raises(SystemExit, match="already exist"):
        extract(har, private, out)
    assert extract(har, private, out, "--force") == 0


def test_glued_url_encoded_sat_is_replaced_and_caught():
    """sat%3D<uuid> (the Modes dialog's form) is replaced, and caught if left."""
    sat = E["sat_urlenc"]
    text = f"href%3Drest%26sat%3D{sat}%26x%3D1"
    assert ctf.find_leaks({"f": text}, ctf.Mapping()), "leak check missed it"
    mapping = ctf.Mapping()
    cleaned = ctf.Sanitizer(mapping).clean(text)
    assert sat not in cleaned
    assert cleaned == f"href%3Drest%26sat%3D{mapping.values[sat][1]}%26x%3D1"


def test_glued_json_escaped_sat_is_replaced_and_caught():
    """A sat after a JSON-escaped `=`, as Gson writes it, is replaced and caught."""
    sat = E["sat_json"]
    text = f'{{"u":"a?sat\\u003d{sat}\\u0026b\\u003d1"}}'
    assert ctf.find_leaks({"f": text}, ctf.Mapping()), "leak check missed it"
    mapping = ctf.Mapping()
    cleaned = ctf.Sanitizer(mapping).clean(text)
    assert sat not in cleaned
    assert json.loads(cleaned)["u"] == f"a?sat={mapping.values[sat][1]}&b=1"


def test_encoded_secrets_are_replaced_in_every_form(private: Path, tmp_path: Path):
    """Planted values URL-encoded, entity-encoded or JSON-escaped are all replaced."""
    out = tmp_path / "out"
    mapfile = private / "map.json"
    assert (
        extract(
            write_har(private), private, out, "--map", str(mapfile), picks=ENCODED_PICKS
        )
        == 0
    )
    outputs = read_outputs(out)
    assert set(outputs) == {"modes_planted.html", "modes.json", "modes.json.meta.txt"}
    for fname, text in outputs.items():
        plain = decoded(text)
        for name, value in {**P, **E}.items():
            for form in encodings(value):
                assert form not in text, f"{name} left in {fname}"
            assert value.lower() not in plain.lower(), f"{name} left encoded in {fname}"
    # Each value is replaced by its dummy in the same encoding, so links still work.
    mapping = ctf.Mapping()
    mapping.load(mapfile)
    dummy = {
        name: mapping.values[value][1]
        for name, value in {**P, **E}.items()
        if value in mapping.values
    }
    page = outputs["modes_planted.html"]
    assert f"sat%3D{dummy['sat_urlenc']}" in page
    assert f"sat%3D{dummy['sat_urlenc_digit']}" in page
    assert f"&amp;sat={dummy['sat_entity']}&amp;" in page
    assert f"to={quote(dummy['email_urlenc'], safe='')}&amp;" in page
    assert f"sat%253D{dummy['sat_double']}" in page
    data = json.loads(outputs["modes.json"])
    assert (
        data["href"]
        == f"rest/adt/mode?sat={dummy['sat_json']}&networkid={dummy['networkid']}"
    )
    assert data["link"] == data["href"]
    assert data["zone"] == "Bedroom Window"
    assert data["contact"] == dummy["email"]


@pytest.mark.parametrize(
    "planted",
    [
        pytest.param(f"sat%3D{P['sat']}", id="sat-after-%3D"),
        pytest.param(f"%26sat%3D{P['sat']}%26", id="sat-between-%26"),
        pytest.param(f"a%3D1%26nw%3D{P['networkid']}", id="networkid-after-%3D"),
        pytest.param(f"?x=1&amp;sat={P['sat']}", id="sat-after-&amp;"),
        pytest.param(f"sat\\u003d{P['sat']}", id="sat-json-escaped"),
        pytest.param("".join(f"%{ord(c):02X}" for c in P["sat"]), id="sat-all-percent"),
        pytest.param(f"to%3D{quote(P['email'], safe='')}", id="email-percent"),
        pytest.param(entities(P["email"]), id="email-entities"),
        pytest.param(P["email"].replace("@", "&#x40;"), id="email-hex-entity"),
        pytest.param(json_escaped(P["email"]), id="email-json-escaped"),
        pytest.param(P["site"].replace("&", "&#38;"), id="site-numeric-entity"),
        pytest.param(
            quote(quote(P["street"], safe=""), safe=""), id="street-double-percent"
        ),
        pytest.param(json_escaped(P["zone"]), id="zone-json-escaped"),
        pytest.param(
            f"onclick=\"go('a.jsp?b=1&amp;sat={P['sat']}')\"", id="sat-in-onclick"
        ),
        pytest.param(
            f'href="a.jsp?networkid={P["networkid"]}"', id="networkid-in-href"
        ),
    ],
)
def test_leak_check_finds_known_values_in_any_encoding(
    planted: str, private: Path, tmp_path: Path
):
    """`check` fails on a mapped value put back URL-, entity- or JSON-encoded."""
    out = tmp_path / "out"
    mapfile = private / "map.json"
    assert extract(write_har(private), private, out, "--map", str(mapfile)) == 0
    check = ["check", "--map", str(mapfile), "--secrets", str(private / "secrets.json")]
    gateway = out / "gateway_planted.html"
    assert ctf.main([*check, str(gateway)]) == 0
    gateway.write_text(gateway.read_text() + planted)
    assert ctf.main([*check, str(gateway)]) == 1


@pytest.mark.parametrize(
    "planted",
    [
        pytest.param("sat%3D5e4d3c2b-1a09-4f8e-a7d6-c5b4a3928170", id="uuid-after-%3D"),
        pytest.param("x%3D1%26nw%3D555555zz666666", id="networkid-after-%3D"),
        pytest.param("to%3Dnew.person%40realmail.test", id="email-percent"),
        pytest.param("sat\\u003d5e4d3c2b-1a09-4f8e-a7d6-c5b4a3928170", id="uuid-json"),
        pytest.param("new.person&#64;realmail.test", id="email-entity"),
    ],
)
def test_leak_check_finds_unmapped_values_in_any_encoding(planted: str, tmp_path: Path):
    """Real-looking values nobody mapped are caught when encoded or glued."""
    fixture = tmp_path / "f.html"
    fixture.write_text(f"<p>{planted}</p>")
    assert ctf.main(["check", str(fixture)]) == 1


def test_leak_check_reports_every_occurrence(tmp_path: Path):
    """An unmapped value is reported on each line it is on, but once per line."""
    sat = E["sat_urlenc"]
    text = f"a={sat}\nb=sat%3D{sat}\nc={sat}\n"
    leaks = ctf.find_leaks({"f": text}, ctf.Mapping())
    assert [leak.line for leak in leaks] == [1, 2, 3]
