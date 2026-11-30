"""
Reading and switching the Pulse mode.

Fixtures are captures from portal 30.0.0-61 on 2026-11-30:
- rest_security_shift.json: the REST mode resource system/modes.jsp reads
- rest_get_auth_token.html: GetAuthToken's (empty) body; the token is a header
- orb_mode_athome.html, orb_mode_custom1.html: the orb before and 2 s after a
  switch to Custom 1
- modes_list.html: the mode dialog, summary/changeMode.jsp
- mode_switch.html: ShiftModeChangeServ's (empty) answer to a switch
"""

import re
import json
from typing import Any
from collections.abc import Callable

import pytest
from lxml import html
from yarl import URL
from aiohttp import client_exceptions
from conftest import MOCKED_API_VERSION
from freezegun import freeze_time
from aioresponses import aioresponses

from pyadtpulse.site import MODE_CONFIRM_ATTEMPTS, ADTPulseSite
from pyadtpulse.util import is_signed_out_url
from pyadtpulse.const import (
    ADT_ORB_URI,
    ADT_LOGIN_URI,
    DEFAULT_API_HOST,
    ADT_CHANGE_MODE_URI,
    ADT_GET_AUTH_TOKEN_URI,
    ADT_SHIFT_MODE_CHANGE_URI,
)
from pyadtpulse.modes import PulseMode, parse_orb_mode, parse_mode_dialog
from pyadtpulse.exceptions import (
    PulseResponseError,
    PulseModeChangeError,
    PulseNotLoggedInError,
    PulseServerConnectionError,
)
from pyadtpulse.pulse_connection import PulseConnection
from pyadtpulse.pulse_connection_status import PulseConnectionStatus
from pyadtpulse.pulse_connection_properties import PulseConnectionProperties
from pyadtpulse.pulse_authentication_properties import PulseAuthenticationProperties

NETWORK_ID = "100000za000001"
USERNAME = "testuser@example.com"
# globalSAToken in system.html
GLOBAL_SA_TOKEN = "73eafe76-85c8-419f-bbb9-05d0155837eb"
# the orb's mode button sat, and the sat inside the mode dialog
ORB_MODE_SAT = "00000000-0000-4000-8000-000000000006"
DIALOG_SAT = "00000000-0000-4000-8000-000000000014"
TOKEN = "REDACTEDTOKEN0001"
EXPECTED_MODES = (
    PulseMode("shiftModes/shiftName1", "At Home"),
    PulseMode("shiftModes/shiftName2", "Out for the Day"),
    PulseMode("shiftModes/shiftName3", "Asleep"),
    PulseMode("shiftModes/shiftName4", "Be Right Back"),
    PulseMode("shiftModes/shiftName5", "Vacation"),
    PulseMode("shiftModes/shiftName6", "Custom 1"),
    PulseMode("shiftModes/shiftName7", "Custom 2"),
    PulseMode("shiftModes/shiftName8", "Custom 3"),
)


@pytest.fixture
def site() -> ADTPulseSite:
    """A site on a logged-in connection."""
    properties = PulseConnectionProperties(DEFAULT_API_HOST)
    properties.api_version = MOCKED_API_VERSION
    connection = PulseConnection(
        PulseConnectionStatus(),
        properties,
        PulseAuthenticationProperties(USERNAME, "testpassword", "testfingerprint"),
    )
    connection._login_succeeded()
    return ADTPulseSite(connection, NETWORK_ID, "Test Site")


def url_pattern(url: str) -> re.Pattern:
    """Match a URL with any query string."""
    return re.compile(re.escape(url) + r"(\?.*)?$")


def shift_json(read_file: Callable[..., str], current: str = "At Home") -> str:
    """
    Return the captured REST mode resource, showing current as the mode.

    The capture shows At Home. For any other mode, move the label and the
    checked flag the way the portal shows a mode.
    """
    data = json.loads(read_file("rest_security_shift.json"))
    data["shiftBtnLabel"] = current
    for button in data["shiftBtn"]:
        button.pop("checked", None)
        if button["label"] == current:
            button["checked"] = True
    return json.dumps(data)


def add_token(responses: aioresponses, url: Callable[..., str], read_file) -> None:
    """Answer GetAuthToken with a token, as Pulse does: in a header."""
    responses.get(
        url_pattern(url(ADT_GET_AUTH_TOKEN_URI)),
        body=read_file("rest_get_auth_token.html"),
        headers={"X-token": TOKEN},
        repeat=True,
    )


def rest_url(url: Callable[..., str]) -> str:
    """The REST mode resource for the test site."""
    return url(f"/rest/adt/client/{NETWORK_ID}/security/shift")


def add_shift(
    responses: aioresponses,
    url: Callable[..., str],
    body: str,
    status: int = 200,
    repeat: bool = False,
) -> None:
    """Answer the REST mode resource."""
    responses.get(
        rest_url(url),
        status=status,
        body=body,
        content_type="application/json",
        repeat=repeat,
    )


def calls(responses: aioresponses, method: str, url: str) -> list[Any]:
    """Return the requests made to a URL, query string ignored."""
    return [
        call
        for (call_method, call_url), call_list in responses.requests.items()
        for call in call_list
        if call_method == method and str(call_url.with_query(None)) == url
    ]


# --------------------------------------------------------------------------
# Parsing


def test_orb_shows_mode_and_dialog_sat(read_file):
    """The orb's mode button carries the current mode and the dialog's sat."""
    assert parse_orb_mode(html.fromstring(read_file("orb_mode_custom1.html"))) == (
        "Custom 1",
        ORB_MODE_SAT,
    )
    assert parse_orb_mode(html.fromstring(read_file("orb_mode_athome.html")))[0] == (
        "At Home"
    )


def test_mode_dialog_form_and_modes(read_file):
    """The dialog gives the switch's own sat and href and the same mode IDs."""
    fields, modes = parse_mode_dialog(read_file("modes_list.html"))
    assert fields == {
        "sat": DIALOG_SAT,
        "href": "rest/adt/ui/client/shift/setCurrentShiftMode",
    }
    assert modes == EXPECTED_MODES


def test_mode_dialog_not_recognized():
    """A page without the dialog's form raises PulseResponseError."""
    with pytest.raises(PulseResponseError):
        parse_mode_dialog("<html><body>Something else</body></html>")


def test_site_mode_follows_orb(site, read_file):
    """Each orb update sets the site's current mode."""
    assert site.mode is None
    site.update_mode_from_etree(html.fromstring(read_file("orb_mode_custom1.html")))
    assert site.mode == "Custom 1"


# --------------------------------------------------------------------------
# Reading over REST


@pytest.mark.asyncio
async def test_update_modes_over_rest(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """The REST read gives the current mode and the list, IDs from the response."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))

    modes = await site.async_update_modes()

    assert modes.current == "At Home"
    assert modes.available == EXPECTED_MODES
    assert modes.can_change
    assert site.mode == "At Home"
    assert site.modes == EXPECTED_MODES
    (token_call,) = calls(
        mocked_server_responses, "GET", get_mocked_url(ADT_GET_AUTH_TOKEN_URI)
    )
    assert token_call.kwargs["params"] == {"sat": GLOBAL_SA_TOKEN}
    (rest_call,) = calls(mocked_server_responses, "GET", rest_url(get_mocked_url))
    headers = rest_call.kwargs["headers"]
    assert headers["X-token"] == TOKEN
    assert headers["X-login"] == USERNAME
    assert headers["Accept"] == "application/json"
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_token_reused_then_renewed(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """One token serves calls for 9 minutes; after that a new one is fetched."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(
        mocked_server_responses, get_mocked_url, shift_json(read_file), repeat=True
    )
    token_url = get_mocked_url(ADT_GET_AUTH_TOKEN_URI)

    with freeze_time("2026-11-30 21:00:00") as frozen:
        await site.async_update_modes()
        frozen.tick(8 * 60)
        await site.async_update_modes()
        assert len(calls(mocked_server_responses, "GET", token_url)) == 1
        frozen.tick(2 * 60)
        await site.async_update_modes()
        assert len(calls(mocked_server_responses, "GET", token_url)) == 2
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_rejected_token_renewed_once(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """A 401 gets a new token and replays the call once."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, "", status=401)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))

    modes = await site.async_update_modes()

    assert modes.current == "At Home"
    token_url = get_mocked_url(ADT_GET_AUTH_TOKEN_URI)
    assert len(calls(mocked_server_responses, "GET", token_url)) == 2
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_unrecognized_rest_falls_back_to_orb(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """REST answering with something other than modes: the orb gives the mode."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    add_shift(mocked_server_responses, get_mocked_url, "<html>maintenance</html>")
    mocked_server_responses.get(
        get_mocked_url(ADT_ORB_URI), body=read_file("orb_mode_custom1.html")
    )

    await site.async_update_modes()
    modes = await site.async_update_modes()

    assert modes.current == "Custom 1"
    assert modes.available == EXPECTED_MODES  # kept from the first read
    assert site.mode == "Custom 1"
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_unrecognized_rest_and_orb(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """With no mode in REST or the orb, PulseResponseError."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, json.dumps({"other": 1}))
    mocked_server_responses.get(
        get_mocked_url(ADT_ORB_URI), body="<html><body></body></html>"
    )

    with pytest.raises(PulseResponseError):
        await site.async_update_modes()
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_no_token_from_pulse(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """GetAuthToken without an X-token: PulseResponseError, then orb fallback."""
    mocked_server_responses.get(
        url_pattern(get_mocked_url(ADT_GET_AUTH_TOKEN_URI)), body="", repeat=True
    )
    mocked_server_responses.get(
        get_mocked_url(ADT_ORB_URI), body=read_file("orb_mode_athome.html")
    )

    modes = await site.async_update_modes()

    assert modes.current == "At Home"
    assert modes.available == ()
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_session_expired_on_token(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """GetAuthToken redirected to sign-in: PulseNotLoggedInError."""
    mocked_server_responses.get(
        url_pattern(get_mocked_url(ADT_GET_AUTH_TOKEN_URI)),
        status=302,
        headers={"Location": get_mocked_url(ADT_LOGIN_URI)},
    )

    with pytest.raises(PulseNotLoggedInError):
        await site.async_update_modes()
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_network_failure(
    site, mocked_server_responses, get_mocked_url, read_file, mock_sleep
):
    """A REST call that can't reach Pulse raises a connection error."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    mocked_server_responses.get(
        rest_url(get_mocked_url),
        exception=client_exceptions.ServerDisconnectedError(),
        repeat=True,
    )

    with pytest.raises(PulseServerConnectionError):
        await site.async_update_modes()
    await site._pulse_connection.async_quick_logout()


# --------------------------------------------------------------------------
# Switching


def add_switch_pages(responses: aioresponses, url: Callable[..., str], read_file):
    """The orb, the mode dialog and the switch, as the portal answers them."""
    responses.get(url(ADT_ORB_URI), body=read_file("orb_mode_athome.html"))
    responses.post(url(ADT_CHANGE_MODE_URI), body=read_file("modes_list.html"))
    responses.post(url(ADT_SHIFT_MODE_CHANGE_URI), body=read_file("mode_switch.html"))


@pytest.mark.asyncio
async def test_set_mode(
    site, mocked_server_responses, get_mocked_url, read_file, mock_sleep
):
    """The switch posts the dialog's form and returns once Pulse shows the mode."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    add_switch_pages(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    add_shift(
        mocked_server_responses, get_mocked_url, shift_json(read_file, "Custom 1")
    )

    await site.async_set_mode("Custom 1")

    assert site.mode == "Custom 1"
    (dialog,) = calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_CHANGE_MODE_URI)
    )
    assert dialog.kwargs["data"] == {"sat": ORB_MODE_SAT}
    (switch,) = calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_SHIFT_MODE_CHANGE_URI)
    )
    assert switch.kwargs["data"] == {
        "sat": DIALOG_SAT,
        "href": "rest/adt/ui/client/shift/setCurrentShiftMode",
        "pendingShiftMode": "shiftModes/shiftName6",
    }
    assert len(calls(mocked_server_responses, "GET", rest_url(get_mocked_url))) == 3
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_by_id(
    site, mocked_server_responses, get_mocked_url, read_file, mock_sleep
):
    """A mode can be named by its ID too."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    add_switch_pages(mocked_server_responses, get_mocked_url, read_file)
    add_shift(
        mocked_server_responses, get_mocked_url, shift_json(read_file, "Custom 1")
    )

    await site.async_set_mode("shiftModes/shiftName6")

    assert site.mode == "Custom 1"
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_refused(
    site, mocked_server_responses, get_mocked_url, read_file, mock_sleep
):
    """Pulse still showing the old mode after the switch: PulseModeChangeError."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(
        mocked_server_responses, get_mocked_url, shift_json(read_file), repeat=True
    )
    add_switch_pages(mocked_server_responses, get_mocked_url, read_file)

    with pytest.raises(PulseModeChangeError, match="still shows mode At Home"):
        await site.async_set_mode("Custom 1")

    assert site.mode == "At Home"
    reads = calls(mocked_server_responses, "GET", rest_url(get_mocked_url))
    assert len(reads) == 1 + MODE_CONFIRM_ATTEMPTS
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_not_accepted(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """Pulse marking modes not ready: refused before anything is posted."""
    data = json.loads(shift_json(read_file))
    data["shiftNotReady"] = True
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, json.dumps(data))

    with pytest.raises(PulseModeChangeError):
        await site.async_set_mode("Custom 1")
    assert not calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_SHIFT_MODE_CHANGE_URI)
    )
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_unknown(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """A mode the site doesn't offer: ValueError, nothing posted."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))

    with pytest.raises(ValueError, match="Pulse offers no mode 'Party'"):
        await site.async_set_mode("Party")
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_already_current(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """Asking for the current mode posts nothing, as the portal's dialog does."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))

    await site.async_set_mode("At Home")

    assert not calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_CHANGE_MODE_URI)
    )
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_session_expired(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """The mode dialog redirected to sign-in: PulseNotLoggedInError, no switch."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    mocked_server_responses.get(
        get_mocked_url(ADT_ORB_URI), body=read_file("orb_mode_athome.html")
    )
    mocked_server_responses.post(
        get_mocked_url(ADT_CHANGE_MODE_URI),
        status=302,
        headers={"Location": get_mocked_url(ADT_LOGIN_URI)},
    )

    with pytest.raises(PulseNotLoggedInError):
        await site.async_set_mode("Custom 1")
    assert not calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_SHIFT_MODE_CHANGE_URI)
    )
    await site._pulse_connection.async_quick_logout()


@pytest.mark.asyncio
async def test_set_mode_dialog_not_recognized(
    site, mocked_server_responses, get_mocked_url, read_file
):
    """A mode dialog without its form: PulseResponseError, no switch."""
    add_token(mocked_server_responses, get_mocked_url, read_file)
    add_shift(mocked_server_responses, get_mocked_url, shift_json(read_file))
    mocked_server_responses.get(
        get_mocked_url(ADT_ORB_URI), body=read_file("orb_mode_athome.html")
    )
    mocked_server_responses.post(
        get_mocked_url(ADT_CHANGE_MODE_URI), body="<html><body>Oops</body></html>"
    )

    with pytest.raises(PulseResponseError):
        await site.async_set_mode("Custom 1")
    assert not calls(
        mocked_server_responses, "POST", get_mocked_url(ADT_SHIFT_MODE_CHANGE_URI)
    )
    await site._pulse_connection.async_quick_logout()


def test_url_helpers_ignore_version():
    """The signed-out check looks past the portal version."""
    assert is_signed_out_url(
        URL("https://portal.adtpulse.com/myhome/31.0.0-39/access/signin.jsp?e=ns")
    )
    assert not is_signed_out_url(
        "https://portal.adtpulse.com/myhome/30.0.0-61/summary/summary.jsp"
    )
    assert not is_signed_out_url(None)
