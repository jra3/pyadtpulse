"""
Pulse modes, such as "At Home" or "Vacation".

The portal calls them shift modes. A mode only changes which Pulse rules and
schedules run; it never arms or disarms the panel. Each account has its own
list, with IDs such as ``shiftModes/shiftName1`` and labels the owner can
rename, so pyadtpulse reads both from the portal and never assumes them.
"""

import re
from typing import Any
from dataclasses import dataclass
from urllib.parse import unquote, parse_qsl

from lxml import html

from .exceptions import PulseResponseError

# The orb's mode button: value is the current mode, and the fifth argument of
# its onclick is the sat that opens the mode dialog (summary/changeMode.jsp)
ORB_MODE_BUTTON_ID = "shift_security_button"
ORB_MODE_SAT_RE = re.compile(r"setShiftState\(\s*(?:'[^']*'\s*,\s*){4}'([^']+)'")
# The mode dialog's doSubmit() posts these fields, URL-encoded, plus
# pendingShiftMode; each mode is offered as doSubmit('<id>', '<label>')
DIALOG_FORM_RE = re.compile(
    r"ajaxpost\(\s*'[^']*ShiftModeChangeServ'\s*,[^,]*,\s*"
    r"decodeURIComponent\(\s*\"([^\"]+)\"\s*\)"
)
_JS_STRING = r"'((?:[^'\\]|\\.)*)'"
DIALOG_MODE_RE = re.compile(rf"doSubmit\(\s*{_JS_STRING}\s*,\s*{_JS_STRING}\s*\)")
_JS_ESCAPE_RE = re.compile(r"\\(.)")


@dataclass(frozen=True)
class PulseMode:
    """A mode the site offers."""

    id: str
    label: str


@dataclass(frozen=True)
class PulseModes:
    """The current mode and the modes on offer."""

    current: str | None
    available: tuple[PulseMode, ...]
    can_change: bool = True

    def find(self, mode: str) -> PulseMode | None:
        """Return the offered mode with this label or ID, if any."""
        for offered in self.available:
            if mode in (offered.label, offered.id):
                return offered
        return None


def parse_shift_json(data: dict[str, Any]) -> PulseModes:
    """
    Read modes from the REST resource rest/adt/client/<network id>/security/shift.

    Raises:
        PulseResponseError: if the JSON lacks the mode list

    """
    buttons = data.get("shiftBtn")
    if not isinstance(buttons, list):
        raise PulseResponseError("security/shift has no shiftBtn list")
    available = []
    current = None
    for button in buttons:
        if not isinstance(button, dict):
            continue
        mode_id, label = button.get("id"), button.get("label")
        if not isinstance(mode_id, str) or not isinstance(label, str):
            continue
        available.append(PulseMode(mode_id, label))
        if button.get("checked") is True:
            current = label
    if not available:
        raise PulseResponseError("security/shift lists no modes")
    label = data.get("shiftBtnLabel")
    if isinstance(label, str) and label:
        current = label
    can_change = not data.get("shiftBtnDisabled") and not data.get("shiftNotReady")
    return PulseModes(current, tuple(available), can_change)


def parse_orb_mode(tree: html.HtmlElement) -> tuple[str | None, str | None]:
    """
    Read the current mode and the mode dialog's sat from the orb.

    Returns:
        tuple[str | None, str | None]: the mode label and the sat, each None
        if the orb has no mode button or the button lacks it

    """
    button = tree.find(f".//input[@id='{ORB_MODE_BUTTON_ID}']")
    if button is None:
        return None, None
    label = (button.get("value") or "").strip() or None
    match = ORB_MODE_SAT_RE.search(button.get("onclick") or "")
    return label, match.group(1) if match else None


def parse_mode_dialog(page: str) -> tuple[dict[str, str], tuple[PulseMode, ...]]:
    """
    Read the switch form and the offered modes from summary/changeMode.jsp.

    Returns:
        tuple: the form fields ShiftModeChangeServ takes (sat and href), and
        the modes the dialog offers

    Raises:
        PulseResponseError: if the page lacks the form or the modes

    """
    match = DIALOG_FORM_RE.search(page)
    if match is None:
        raise PulseResponseError("mode dialog has no ShiftModeChangeServ form")
    fields = dict(parse_qsl(unquote(match.group(1)), keep_blank_values=True))
    if not fields.get("sat") or not fields.get("href"):
        raise PulseResponseError("mode dialog form lacks sat or href")
    modes = tuple(
        PulseMode(_JS_ESCAPE_RE.sub(r"\1", mode_id), _JS_ESCAPE_RE.sub(r"\1", label))
        for mode_id, label in DIALOG_MODE_RE.findall(page)
    )
    if not modes:
        raise PulseResponseError("mode dialog offers no modes")
    return fields, modes
