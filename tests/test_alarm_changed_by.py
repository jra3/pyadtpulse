"""Who last armed or disarmed the system, read from the portal's history page."""

import re
from datetime import datetime
from unittest.mock import AsyncMock
from collections.abc import Callable

import pytest
from lxml import html
from freezegun import freeze_time
from aioresponses import aioresponses

from pyadtpulse.site import _parse_panel_history
from pyadtpulse.const import ADT_LOGIN_URI, ADT_HISTORY_URI
from pyadtpulse.exceptions import PulseNotLoggedInError
from pyadtpulse.alarm_panel import ADT_ALARM_OFF, ADT_ALARM_HOME
from pyadtpulse.pulse_connection import PulseConnection
from pyadtpulse.pyadtpulse_async import PyADTPulseAsync

pytestmark = pytest.mark.own_history

# history_24h.html was captured at 10:16 AM local time on this day; its rows
# say "Today ...", so the tests run frozen just after
NOW = "2026-11-30 10:20:00"
# The fixture's newest panel rows, newest first:
#   Today 10:05 AM  Armed Away by Test User - FAILED. Bypass Not Enabled.
#   Today 7:07 AM   Disarmed by Master access code 2.
#   Today 12:25 AM  Armed Stay by Master access code 2.
KEYPAD_DISARM = "Disarmed by Master access code 2."


def history_url(get_mocked_url: Callable[..., str]) -> re.Pattern:
    """Match the history page with any query string."""
    return re.compile(re.escape(get_mocked_url(ADT_HISTORY_URI)) + r"(\?.*)?$")


def orb_url(get_mocked_url: Callable[..., str]) -> re.Pattern:
    """Match the orb with any query string."""
    return re.compile(re.escape(get_mocked_url("/ajax/orb.jsp")) + r"(\?.*)?$")


def history_time_filters(responses: aioresponses) -> list[str]:
    """Return the timefilter of each history page request, in order."""
    return [
        url.query["timefilter"]
        for (method, url), calls in responses.requests.items()
        for _ in calls
        if method == "GET" and url.path.endswith(ADT_HISTORY_URI)
    ]


def local_ts(when: str) -> int:
    """Return the Unix time of a local date and time, the way the code sees it."""
    with freeze_time(NOW):
        return int(datetime.fromisoformat(when).timestamp())


def with_arm_stay(history: str, by: str = "Test User") -> str:
    """Turn the 7:07 AM keypad disarm into a 10:19 AM Armed Stay by someone."""
    armed = history.replace(
        f'Today 7:07 AM</span></th><td valign="middle"><a href="javascript:'
        f"historyLinkNavigation('U2VjdXJpdHkgUGFuZWw=', 'device');\" title=\"Access "
        f'device history"><strong>Security Panel</strong></a> {KEYPAD_DISARM}',
        'Today 10:19 AM</span></th><td valign="middle"><a href="javascript:'
        "historyLinkNavigation('U2VjdXJpdHkgUGFuZWw=', 'device');\" title=\"Access "
        'device history"><strong>Security Panel</strong></a> Armed Stay by '
        f"{by}.",
    )
    assert armed != history
    return armed


async def login(read_file: Callable[..., str], mocker) -> PyADTPulseAsync:
    """Log in, with Pulse answering the sign-in with a disarmed summary page."""
    p = PyADTPulseAsync("testuser@example.com", "testpassword", "testfingerprint")

    async def login_query() -> html.HtmlElement:
        p._pulse_connection._login_succeeded()
        return html.fromstring(read_file("summary.html"))

    mocker.patch.object(
        PulseConnection, "async_do_login_query", new=AsyncMock(side_effect=login_query)
    )
    with freeze_time(NOW):
        await p.async_login()
    return p


async def stop(p: PyADTPulseAsync) -> None:
    """Stop the keepalive task and close the session, without a logout request."""
    await p._cancel_task(p._timeout_task)
    await p._pulse_connection.async_quick_logout()


def test_parse_skips_failed_arm(read_file: Callable[..., str]):
    """The newest arm or disarm that worked wins; a FAILED arm changed nothing."""
    tree = html.fromstring(read_file("history_24h.html"))
    with freeze_time(NOW):
        status, who, when = _parse_panel_history(tree)
    assert (status, who) == (ADT_ALARM_OFF, "Master access code 2")
    assert when == datetime(2026, 11, 30, 7, 7)


def test_parse_row_naming_nobody():
    """A panel row without "by" still gives the change and its time."""
    tree = html.fromstring(
        "<div><table id='myTable'><tr><th><span class='p_timestampText'>Today 9:00"
        " AM</span></th><td><strong>Security Panel</strong> Disarmed.</td></tr>"
        "</table></div>"
    )
    with freeze_time(NOW):
        assert _parse_panel_history(tree) == (
            ADT_ALARM_OFF,
            None,
            datetime(2026, 11, 30, 9, 0),
        )


def test_parse_page_without_panel_rows():
    """A page with zone rows only has no change to report."""
    tree = html.fromstring(
        "<div><table id='myTable'><tr><th><span class='p_timestampText'>Today 9:00"
        " AM</span></th><td><strong>Front Door</strong> (Zone 3) set to Open.</td>"
        "</tr></table></div>"
    )
    assert _parse_panel_history(tree) is None


@pytest.mark.asyncio
async def test_login_reads_who_last_changed(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """At login, a week of history says who made the change the panel shows."""
    mocked_server_responses.get(
        history_url(get_mocked_url), body=read_file("history_24h.html")
    )
    p = await login(read_file, mocker)
    try:
        panel = p.site.alarm_control_panel
        assert panel.status == ADT_ALARM_OFF
        assert panel.changed_by == "Master access code 2"
        assert panel.changed_at == local_ts("2026-11-30 07:07")
        assert history_time_filters(mocked_server_responses) == ["168"]
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_arm_change_reads_last_hour(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """When the orb shows a new arm state, the past hour of history names who."""
    history = read_file("history_24h.html")
    mocked_server_responses.get(history_url(get_mocked_url), body=history)
    p = await login(read_file, mocker)
    try:
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("orb_armed_stay.html"), repeat=True
        )
        mocked_server_responses.get(
            history_url(get_mocked_url), body=with_arm_stay(history), repeat=True
        )
        with freeze_time(NOW):
            assert await p.async_update()
            # the orb repeats the same state: nothing more to read
            assert await p.async_update()
        panel = p.site.alarm_control_panel
        assert panel.status == ADT_ALARM_HOME
        assert panel.changed_by == "Test User"
        assert panel.changed_at == local_ts("2026-11-30 10:19")
        assert history_time_filters(mocked_server_responses) == ["168", "1"]
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_history_row_written_after_orb_change(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """If ADT hasn't written the arm yet, the next update reads history again."""
    history = read_file("history_24h.html")
    mocked_server_responses.get(history_url(get_mocked_url), body=history)
    p = await login(read_file, mocker)
    try:
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("orb_armed_stay.html"), repeat=True
        )
        mocked_server_responses.get(history_url(get_mocked_url), body=history)
        mocked_server_responses.get(
            history_url(get_mocked_url), body=with_arm_stay(history), repeat=True
        )
        panel = p.site.alarm_control_panel
        with freeze_time(NOW):
            assert await p.async_update()
            # the newest row is still the disarm: don't credit it with the arm
            assert panel.changed_by is None
            assert panel.changed_at is None
            assert await p.async_update()
            assert await p.async_update()
        assert panel.changed_by == "Test User"
        assert history_time_filters(mocked_server_responses) == ["168", "1", "1"]
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_gives_up_when_history_never_shows_the_change(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """A change history never records costs a bounded number of reads."""
    mocked_server_responses.get(
        history_url(get_mocked_url), body=read_file("history_24h.html"), repeat=True
    )
    p = await login(read_file, mocker)
    try:
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("orb_armed_stay.html"), repeat=True
        )
        with freeze_time(NOW):
            for _ in range(5):
                assert await p.async_update()
        assert p.site.alarm_control_panel.changed_by is None
        assert history_time_filters(mocked_server_responses) == ["168", "1", "1", "1"]
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_unrecognized_history_page_is_read_again(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """A page without the event table changes nothing and is tried again."""
    mocked_server_responses.get(
        history_url(get_mocked_url), body=read_file("summary.html")
    )
    p = await login(read_file, mocker)
    try:
        panel = p.site.alarm_control_panel
        assert panel.changed_by is None
        assert panel.changed_at is None
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("summary.html")
        )
        mocked_server_responses.get(
            history_url(get_mocked_url), body=read_file("history_24h.html")
        )
        with freeze_time(NOW):
            assert await p.async_update()
        assert panel.changed_by == "Master access code 2"
        assert history_time_filters(mocked_server_responses) == ["168", "168"]
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_history_network_failure(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
    mock_sleep,
):
    """If the history page fails, login still works and the next update retries."""
    mocked_server_responses.get(history_url(get_mocked_url), status=500, repeat=True)
    p = await login(read_file, mocker)
    try:
        panel = p.site.alarm_control_panel
        assert panel.status == ADT_ALARM_OFF
        assert panel.changed_by is None
        # the 500s are used up; serve the page now
        mocked_server_responses._matches.clear()
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("summary.html")
        )
        mocked_server_responses.get(
            history_url(get_mocked_url), body=read_file("history_24h.html")
        )
        with freeze_time(NOW):
            assert await p.async_update()
        assert panel.changed_by == "Master access code 2"
    finally:
        await stop(p)


@pytest.mark.asyncio
async def test_history_session_expired(
    mocked_server_responses: aioresponses,
    get_mocked_url: Callable[..., str],
    read_file: Callable[..., str],
    mocker,
):
    """A history request answered with the sign-in page raises not logged in."""
    mocked_server_responses.get(
        history_url(get_mocked_url), body=read_file("history_24h.html")
    )
    p = await login(read_file, mocker)
    try:
        mocked_server_responses.get(
            orb_url(get_mocked_url), body=read_file("orb_armed_stay.html")
        )
        mocked_server_responses.get(
            history_url(get_mocked_url),
            status=302,
            headers={"Location": get_mocked_url(ADT_LOGIN_URI) + "?e=ns"},
        )
        mocked_server_responses.get(
            get_mocked_url(ADT_LOGIN_URI) + "?e=ns", body=read_file("signin.html")
        )
        with freeze_time(NOW), pytest.raises(PulseNotLoggedInError):
            await p.async_update()
        # the disarm's keypad code didn't arm it; who did isn't known yet
        assert p.site.alarm_control_panel.changed_by is None
    finally:
        await stop(p)
