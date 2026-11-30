"""
Calls to the Pulse portal's REST endpoints.

A few portal pages read JSON from ``/myhome/<version>/rest/adt/...`` instead
of rendering HTML. The page first asks
``myaccount/GetAuthToken?sat=<globalSAToken>`` for a token, which comes back in
the ``X-token`` response header, and then sends it with every REST call along
with ``X-login`` (the username). ``globalSAToken`` is a script variable on pages
such as system.jsp; it is not the ``sat`` on the arm buttons.

A token lasts 10 minutes. The portal's own script gets a new one when a call
answers 401, and so does PulseRestClient; it also renews a token shortly before
it expires, and drops everything when pyadtpulse logs in again.
"""

import re
import json
import asyncio
import logging
from http import HTTPStatus
from time import time
from typing import Any

from typeguard import typechecked

from .util import is_signed_out_url
from .const import ADT_SYSTEM_URI, ADT_GET_AUTH_TOKEN_URI
from .exceptions import PulseResponseError, PulseNotLoggedInError
from .pulse_connection import PulseConnection

LOG = logging.getLogger(__name__)

GLOBAL_SA_TOKEN_RE = re.compile(r"globalSAToken\s*=\s*['\"]([^'\"]+)['\"]")
# Pulse doesn't say how long a token lasts; captures show 10 minutes. Renew a
# minute early so a call never goes out with a token about to expire.
REST_TOKEN_LIFETIME = 10 * 60
REST_TOKEN_RENEW_MARGIN = 60
REST_HEADERS = {
    "Accept": "application/json",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
}


class PulseRestClient:
    """Makes REST calls with a token it gets and renews as needed."""

    __slots__ = (
        "_connection",
        "_lock",
        "_login_time",
        "_sa_token",
        "_token",
        "_token_expires",
    )

    @typechecked
    def __init__(self, connection: PulseConnection) -> None:
        """
        Initialize.

        Args:
            connection (PulseConnection): the logged-in connection to use

        """
        self._connection = connection
        self._lock = asyncio.Lock()
        self._login_time = 0
        self._sa_token: str | None = None
        self._token: str | None = None
        self._token_expires = 0.0

    def _forget_tokens_from_old_logins(self) -> None:
        """Drop tokens that belong to an earlier login session."""
        login_time = self._connection.last_login_time
        if login_time != self._login_time:
            self._login_time = login_time
            self._sa_token = None
            self._token = None

    async def _async_fetch_sa_token(self) -> str:
        """
        Read globalSAToken from system.jsp.

        Raises:
            PulseNotLoggedInError: if Pulse sent the request to sign in
            PulseResponseError: if the page has no globalSAToken

        """
        code, text, url = await self._connection.async_query(ADT_SYSTEM_URI)
        if is_signed_out_url(url):
            raise PulseNotLoggedInError()
        match = GLOBAL_SA_TOKEN_RE.search(text or "")
        if code != HTTPStatus.OK or match is None:
            raise PulseResponseError(f"no globalSAToken on {ADT_SYSTEM_URI}")
        return match.group(1)

    async def _async_request_token(self, sa_token: str) -> str | None:
        """Ask GetAuthToken for a token; None if Pulse gave none."""
        result = await self._connection.async_query_with_headers(
            ADT_GET_AUTH_TOKEN_URI,
            extra_params={"sat": sa_token},
            extra_headers={"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
        )
        if is_signed_out_url(result.url):
            raise PulseNotLoggedInError()
        return result.headers.get("X-token") or None

    async def _async_token(self, renew: bool) -> str:
        """
        Return a token, getting a new one if needed or if renew is True.

        Raises:
            PulseNotLoggedInError: if the portal session has ended
            PulseResponseError: if Pulse gives no token

        """
        async with self._lock:
            self._forget_tokens_from_old_logins()
            if not renew and self._token and time() < self._token_expires:
                return self._token
            self._token = None
            token = None
            if self._sa_token is not None:
                token = await self._async_request_token(self._sa_token)
            if token is None:
                # first call, or the globalSAToken went stale: read it again
                self._sa_token = await self._async_fetch_sa_token()
                token = await self._async_request_token(self._sa_token)
            if token is None:
                raise PulseResponseError(f"{ADT_GET_AUTH_TOKEN_URI} gave no X-token")
            self._token = token
            self._token_expires = time() + REST_TOKEN_LIFETIME - REST_TOKEN_RENEW_MARGIN
            return token

    @typechecked
    async def async_get_json(self, uri: str) -> dict[str, Any]:
        """
        GET a REST resource and return its JSON object.

        Args:
            uri (str): the path after /myhome/<version>, such as
                /rest/adt/client/<network id>/security/shift

        Returns:
            dict[str, Any]: the decoded JSON object

        Raises:
            PulseNotLoggedInError: if the portal session has ended
            PulseResponseError: if Pulse gives no token, rejects a fresh one,
                or answers with something other than a JSON object
            PulseClientConnectionError: on a client-side network failure
            PulseServerConnectionError: on a server error or timeout
            PulseServiceTemporarilyUnavailableError: on HTTP 429 or 503

        """
        for renew in (False, True):
            token = await self._async_token(renew)
            result = await self._connection.async_query_with_headers(
                uri,
                extra_headers={
                    **REST_HEADERS,
                    "X-token": token,
                    "X-login": self._connection.username,
                },
                accepted_errors=(HTTPStatus.UNAUTHORIZED,),
            )
            if is_signed_out_url(result.url):
                raise PulseNotLoggedInError()
            if result.status == HTTPStatus.UNAUTHORIZED:
                LOG.debug("Pulse refused the REST token for %s; getting a new one", uri)
                continue
            try:
                data = json.loads(result.text or "")
            except ValueError as ex:
                raise PulseResponseError(f"{uri} did not return JSON") from ex
            if not isinstance(data, dict):
                raise PulseResponseError(f"{uri} did not return a JSON object")
            return data
        raise PulseResponseError(f"{uri} refused a new REST token")
