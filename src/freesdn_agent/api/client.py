"""
FreeSDN API Client.

Handles REST API communication with FreeSDN server.
"""

import logging
import threading
from datetime import datetime, timedelta
from typing import Any

import httpx
from pydantic import BaseModel

from freesdn_agent.core.exceptions import AuthenticationError, ConnectionError

logger = logging.getLogger(__name__)

#: How long the window's client waits before it signs in again by itself after the server
#: refused the login though the password may be right: a second factor (400), a locked
#: account (423), too many logins (429). The window asks for something every minute, and
#: 20 refused logins in five minutes count as a wrong password.
_SIGN_IN_PAUSE = timedelta(minutes=5)

#: The most discovered hosts the window reads, and how many at a time. It draws every one of
#: them; with more it says that it does not show them all.
MAX_DISCOVERED_HOSTS = 5000
_HOSTS_PER_PAGE = 500


class TokenInfo(BaseModel):
    """JWT token information."""
    access_token: str
    refresh_token: str
    expires_at: datetime


def describe_error(resp: httpx.Response) -> str:
    """Turn FastAPI's validation error body into one readable line.

    ``{"detail":[{"type":"missing","loc":["body","site_id"],...}]}`` is not
    something to put in front of an operator on the first command they run.
    """
    try:
        detail = resp.json().get("detail")
    except Exception:
        return resp.text

    if not isinstance(detail, list):
        return str(detail)

    parts = []
    for item in detail:
        if not isinstance(item, dict):
            continue
        field = ".".join(str(x) for x in item.get("loc", [])[1:]) or "request"
        parts.append(f"{field}: {item.get('msg', 'invalid')}")
    return "; ".join(parts) or resp.text


class SecondFactorNeeded(AuthenticationError):
    """The password is right, and the server asks for the code of the second factor."""

    def __init__(self, challenge: str):
        super().__init__("This account asks for the code of its second factor")
        self.challenge = challenge


def second_factor_challenge(client: httpx.Client, username: str, password: str) -> str:
    """What the code of an account's second factor is sent with; "" for an account without
    one. ``/auth/token`` cannot ask for a code and answers 400, which read as a dead end:
    such an account could not register an agent or connect the window (E1144)."""
    response = client.post("/api/v1/auth/login", json={"login": username, "password": password})
    try:
        answer = response.json() if response.status_code == 200 else {}
    except ValueError:
        return ""
    return str(answer.get("mfa_token") or "") if answer.get("require_mfa") else ""


def browser_session(response: httpx.Response) -> TokenInfo:
    """The login in an answer meant for a browser, which gets it as cookies."""
    if response.status_code != 200:
        raise AuthenticationError(describe_error(response))
    try:
        return TokenInfo(
            access_token=response.cookies["freesdn_access"],
            refresh_token=response.cookies["freesdn_refresh"],
            expires_at=datetime.utcnow() + timedelta(seconds=response.json()["expires_in"]),
        )
    except (KeyError, TypeError, ValueError):
        raise AuthenticationError("The server's answer holds no login") from None


def answer_challenge(client: httpx.Client, challenge: str, code: str) -> TokenInfo:
    """The login that the code of the second factor completes."""
    response = client.post(
        "/api/v1/auth/login/mfa",
        json={"mfa_token": challenge, "code": code.replace(" ", "")},
    )
    return browser_session(response)


def is_api_answer(response: httpx.Response) -> bool:
    """Whether FreeSDN's API said it is there. Its web page answers any address it does not
    know with 200, also while the API is down (E1145)."""
    try:
        return response.status_code == 200 and isinstance(response.json(), dict)
    except ValueError:
        return False


def adopt_one_by_one(client: httpx.Client, headers: dict, hosts: list[dict]) -> dict:
    """Adopt hosts that the user named or chose, each by itself. One of them may be a known
    device at a new address: a bulk adoption refuses it, and this one says that it is another
    machine or, with a ``device_id``, that it is that device. The answer is that of a bulk
    adoption."""
    results = []
    for host in hosts:
        resp = client.post("/api/v1/discovery/adopt", json=host, headers=headers)
        if resp.status_code == 200:
            result = {**resp.json(), "status": "adopted"}
        else:
            result = {"status": "failed", "error": describe_error(resp)}
        results.append({**result, "ip_address": host["ip_address"]})
    adopted = sum(result["status"] == "adopted" for result in results)
    return {
        "total": len(results),
        "succeeded": adopted,
        "failed": len(results) - adopted,
        "results": results,
    }


def _plain_mac(mac: str | None) -> str:
    return (mac or "").replace(":", "").replace("-", "").replace(".", "").upper()


def _refuse_cross_origin(response: httpx.Response) -> None:
    """Refuse a redirect off the server's origin before it is followed.

    A login carries the password in its body, and a 307 or 308 sends that body again
    to wherever the server's answer points; every other call carries the agent's
    token. A redirect is followed only on the same scheme, host and port, or from
    HTTP to HTTPS on the same host. The location is not told: it can carry
    credentials.
    """
    if not response.is_redirect:
        return
    here = response.request.url
    try:
        there = here.join(response.headers["location"])
    except (KeyError, httpx.InvalidURL):
        return  # nothing httpx would follow
    same_host = (there.host or "").lower() == (here.host or "").lower()
    upgrade = here.scheme == "http" and there.scheme == "https"
    if same_host and ((there.scheme, there.port) == (here.scheme, here.port) or upgrade):
        return
    raise httpx.HTTPStatusError(
        f"The server answered with HTTP {response.status_code}, a redirect to another "
        "host, scheme or port; it was not followed",
        request=response.request,
        response=response,
    )


async def _refuse_cross_origin_async(response: httpx.Response) -> None:
    _refuse_cross_origin(response)


class FreeSDNClient:
    """REST API client for FreeSDN server."""

    def __init__(self, base_url: str):
        """
        Initialize the client.

        Args:
            base_url: FreeSDN server URL (e.g., https://freesdn.example.com)
        """
        self.base_url = base_url.rstrip("/")
        self._token_info: TokenInfo | None = None
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "FreeSDNClient":
        """Async context manager entry."""
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=30.0,
            follow_redirects=True,
            event_hooks={"response": [_refuse_cross_origin_async]},
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        if self._client:
            await self._client.aclose()
            self._client = None

    @property
    def is_authenticated(self) -> bool:
        """Check if client has valid authentication."""
        if not self._token_info:
            return False
        # Check if token is expired (with 1 minute buffer)
        return datetime.utcnow() < self._token_info.expires_at - timedelta(minutes=1)

    async def login(self, username: str, password: str) -> bool:
        """
        Authenticate with FreeSDN server via OAuth2 password grant.

        Uses /auth/token (OAuth2 form endpoint) which returns raw bearer tokens
        in the JSON body — the correct path for non-browser agent clients.
        /auth/login is the browser endpoint and no longer returns tokens in the
        JSON body.

        Args:
            username: Username (email)
            password: Password

        Returns:
            True if authentication successful

        Raises:
            AuthenticationError: If authentication fails
        """
        if not self._client:
            raise ConnectionError("Client not initialized. Use async context manager.")

        try:
            # Use OAuth2 password-grant endpoint which returns bearer tokens in
            # the response body.  The browser /auth/login endpoint no longer
            # returns tokens in JSON (tokens are httpOnly
            # cookies for browsers; Bearer headers for API / agent callers).
            response = await self._client.post(
                "/api/v1/auth/token",
                data={"username": username, "password": password},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

            if response.status_code == 200:
                data = response.json()
                self._token_info = TokenInfo(
                    access_token=data["access_token"],
                    refresh_token=data["refresh_token"],
                    expires_at=datetime.utcnow() + timedelta(seconds=data.get("expires_in", 3600)),
                )
                # Store credentials so refresh_token() can re-authenticate
                # when the access token expires (/auth/refresh
                # no longer returns tokens in JSON; agent must re-login via
                # /auth/token instead).
                self._stored_creds = {"username": username, "password": password}

                # Drop the browser session cookies /auth/token also sets.
                # This client is persistent, so without this every later request
                # carries BOTH a bearer header and a session cookie -- and the
                # server enforces CSRF for exactly that combination, on purpose:
                # an attacker able to send "Authorization: Bearer garbage"
                # alongside a victim's cookie would otherwise bypass it. Reads
                # are unaffected (CSRF applies to unsafe methods only), so this
                # shows up as every WRITE failing 403 while GETs look healthy.
                # Verified against a live controller:
                #   push_discovery_results -> 403 {"message": "CSRF token missing"}
                # SyncFreeSDNClient below is immune by construction -- it builds
                # a fresh httpx.Client per call -- which is why the GUI never hit
                # this. Do not "optimise" that into a shared client.
                self._client.cookies.clear()

                logger.info(f"Successfully authenticated as {username}")
                return True
            elif response.status_code == 401:
                raise AuthenticationError("Invalid username or password")
            else:
                raise AuthenticationError(f"Authentication failed: {response.status_code}")

        except httpx.RequestError as e:
            raise ConnectionError(f"Failed to connect to server: {e}")

    async def refresh_token(self) -> bool:
        """Refresh the access token via the OAuth2 /auth/token endpoint.

        /auth/refresh is the browser cookie endpoint and no longer returns raw
        tokens in the JSON body.  Non-browser agent callers
        that need a fresh bearer token should re-authenticate via
        POST /auth/token (OAuth2 password grant) which always returns tokens in
        the response body.

        Note: this client stores credentials only for the session; if they are
        no longer available the method returns False and the caller must invoke
        ``login()`` with fresh credentials.
        """
        if not self._client or not self._token_info:
            return False

        # Stored credentials for re-authentication.  The attribute is only
        # present when the caller used ``login_with_credentials()`` (see below).
        creds = getattr(self, "_stored_creds", None)
        if not creds:
            logger.warning(
                "Cannot refresh token: no stored credentials available. "
                "Call login() again with username/password."
            )
            return False

        try:
            return await self.login(creds["username"], creds["password"])
        except Exception as e:
            logger.warning(f"Failed to refresh token: {e}")
            return False

    def _get_headers(self) -> dict:
        """Get request headers with authentication."""
        headers = {"Content-Type": "application/json"}
        if self._token_info:
            headers["Authorization"] = f"Bearer {self._token_info.access_token}"
        return headers

    async def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs
    ) -> httpx.Response:
        """Make an authenticated request."""
        if not self._client:
            raise ConnectionError("Client not initialized")

        # Refresh token if needed
        if self._token_info and not self.is_authenticated:
            await self.refresh_token()

        headers = self._get_headers()
        headers.update(kwargs.pop("headers", {}))

        return await self._client.request(
            method,
            endpoint,
            headers=headers,
            **kwargs
        )

    # --- API Methods ---

    async def get_sites(self) -> list[dict]:
        """Get list of sites."""
        response = await self._request("GET", "/api/v1/sites")
        response.raise_for_status()
        return response.json()

    async def get_devices(self, site_id: str | None = None) -> list[dict]:
        """Get list of devices."""
        params = {}
        if site_id:
            params["site_id"] = site_id

        response = await self._request("GET", "/api/v1/devices", params=params)
        response.raise_for_status()
        return response.json()

    async def create_device(self, device_data: dict) -> dict:
        """Create a new device."""
        response = await self._request("POST", "/api/v1/devices", json=device_data)
        response.raise_for_status()
        return response.json()

    async def bulk_create_devices(self, devices: list[dict]) -> dict:
        """Bulk create devices."""
        response = await self._request(
            "POST",
            "/api/v1/devices/bulk",
            json={"devices": devices}
        )
        response.raise_for_status()
        return response.json()

    async def push_discovery_results(self, results: list[dict], site_id: str) -> dict:
        """Push discovery results to FreeSDN's POST /api/v1/discovery/results.

        Pass-through; backend Pydantic shapes / discards unknown fields.
        Returns the upsert summary: ``{created, updated, skipped, site_id}``.
        """
        response = await self._request(
            "POST",
            "/api/v1/discovery/results",
            json={"results": results, "site_id": site_id}
        )
        response.raise_for_status()
        return response.json()

    async def test_connection(self) -> bool:
        """Test connection to FreeSDN server."""
        try:
            if not self._client:
                async with httpx.AsyncClient(base_url=self.base_url, timeout=10.0) as client:
                    if is_api_answer(await client.get("/api/v1/health/")):
                        return True
                    # An API reached without the web page before it
                    return is_api_answer(await client.get("/health"))
            else:
                if is_api_answer(await self._client.get("/api/v1/health/")):
                    return True
                return is_api_answer(await self._client.get("/health"))
        except Exception as e:
            logger.warning(f"Connection test failed: {e}")
            return False


class SyncFreeSDNClient:
    """
    Synchronous wrapper for FreeSDNClient.

    Use this from UI code where async is not convenient.
    """

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self._token_info: TokenInfo | None = None
        # Name and password of this session, in memory only: the login ends after an
        # hour while the window stays open for days, and /auth/refresh is the browser's.
        self._stored_creds: tuple[str, str] | None = None
        self._no_sign_in_before: datetime | None = None
        # A login with a second factor is renewed by its refresh token: its code is
        # good for one login.
        self._renews = False
        self._renewing = threading.Lock()

    def _get_client(self) -> httpx.Client:
        """Get a sync HTTP client."""
        return httpx.Client(
            base_url=self.base_url,
            timeout=30.0,
            follow_redirects=True,
            event_hooks={"response": [_refuse_cross_origin]},
        )

    def _get_headers(self) -> dict:
        """Get request headers with authentication, signing in again when it has ended."""
        pause = self._no_sign_in_before
        may_sign_in = self._stored_creds and (pause is None or datetime.utcnow() >= pause)
        if self._token_info and may_sign_in and not self.is_authenticated:
            try:
                self.login(*self._stored_creds)
            except (AuthenticationError, ConnectionError) as e:
                # The request goes out with the old login; its refusal reaches the caller.
                logger.warning(f"Could not sign in again: {e}")
        elif self._token_info and self._renews:
            with self._renewing:  # A refresh token is good once, and two threads ask
                if not self.is_authenticated:
                    self._renew()
        headers = {"Content-Type": "application/json"}
        if self._token_info:
            headers["Authorization"] = f"Bearer {self._token_info.access_token}"
        return headers

    def _renew(self) -> None:
        """Go on with a login that has a second factor; the refusal reaches the caller."""
        try:
            with self._get_client() as client:
                response = client.post(
                    "/api/v1/auth/refresh",
                    json={"refresh_token": self._token_info.refresh_token},
                )
            if response.status_code >= 500 or response.status_code == 429:
                return  # Busy or starting: the token is still good
            self._token_info = browser_session(response)
        except httpx.RequestError as e:
            logger.warning(f"Could not renew the login: {e}")
        except AuthenticationError as e:
            logger.warning(f"The login has ended: {e}")
            self._renews = False

    def confirm_second_factor(self, challenge: str, code: str) -> None:
        """Complete the login that ``SecondFactorNeeded`` stopped."""
        try:
            with self._get_client() as client:
                self._token_info = answer_challenge(client, challenge, code)
        except httpx.RequestError as e:
            raise ConnectionError(f"Failed to connect to server: {e}") from e
        self._stored_creds = None
        self._renews = True

    def _get_all(self, path: str, params: dict[str, Any], per_page: int) -> list[dict]:
        """Every row of a list the server gives in pages.

        ``per_page`` is the most the server allows for that list. Asking without a page
        gave the first 20 or 25 rows, so a known device showed up as new.
        """
        rows: list[dict] = []
        page = 1
        with self._get_client() as client:
            while True:
                response = client.get(
                    path,
                    params={**params, "page": page, "per_page": per_page},
                    headers=self._get_headers(),
                )
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    return data or []
                items = data.get("items", data.get("data", []))
                rows.extend(items)
                if not items or len(rows) >= data.get("total", 0):
                    return rows
                page += 1

    @property
    def is_authenticated(self) -> bool:
        """Check if client has valid authentication."""
        if not self._token_info:
            return False
        return datetime.utcnow() < self._token_info.expires_at - timedelta(minutes=1)

    def test_connection(self) -> bool:
        """Test connection to FreeSDN server."""
        try:
            with self._get_client() as client:
                if is_api_answer(client.get("/api/v1/health/")):
                    return True
                # An API reached without the web page before it
                return is_api_answer(client.get("/health"))
        except Exception as e:
            logger.warning(f"Connection test failed: {e}")
            return False

    def login(self, username: str, password: str) -> bool:
        """Authenticate with FreeSDN server via the OAuth2 password grant.

        Uses /auth/token (OAuth2 form endpoint), which returns bearer tokens in
        the JSON body — the correct path for non-browser agent clients. The
        browser /auth/login endpoint no longer returns tokens in JSON
: tokens are httpOnly cookies for browsers and Bearer
        headers for API / agent callers.
        """
        try:
            with self._get_client() as client:
                response = client.post(
                    "/api/v1/auth/token",
                    data={"username": username, "password": password},
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )

                if response.status_code == 200:
                    data = response.json()
                    self._token_info = TokenInfo(
                        access_token=data["access_token"],
                        refresh_token=data["refresh_token"],
                        expires_at=datetime.utcnow() + timedelta(seconds=data.get("expires_in", 3600))
                    )
                    self._stored_creds = (username, password)
                    self._renews = False
                    self._no_sign_in_before = None
                    logger.info(f"Successfully authenticated as {username}")
                    return True
                elif response.status_code == 401:
                    # Not offered again: the server locks the account after a few refusals.
                    self._stored_creds = None
                    raise AuthenticationError("Invalid username or password")
                elif response.status_code == 400 and (
                    challenge := second_factor_challenge(client, username, password)
                ):
                    self._stored_creds = None
                    raise SecondFactorNeeded(challenge)
                else:
                    # A server that is busy, starting or limiting logins says nothing
                    # about the password, and the caller forgets a refused one.
                    if 400 <= response.status_code < 500:
                        self._no_sign_in_before = datetime.utcnow() + _SIGN_IN_PAUSE
                    raise ConnectionError(
                        f"The server did not accept the login (HTTP {response.status_code})"
                    )

        except httpx.RequestError as e:
            raise ConnectionError(f"Failed to connect to server: {e}")

    def get_sites(self) -> list[dict]:
        """Get list of sites."""
        return self._get_all("/api/v1/sites", {}, per_page=100)

    def get_devices(self, site_id: str | None = None) -> list[dict]:
        """Get list of devices."""
        params = {}
        if site_id:
            params["site_id"] = site_id
        return self._get_all("/api/v1/devices", params, per_page=500)

    def get_discovered_hosts(
        self,
        site_id: str | None = None,
        show_adopted: bool = False,
    ) -> list[dict]:
        """Get discovered hosts (devices.discovered_hosts) from the backend, those seen last
        first and at most ``MAX_DISCOVERED_HOSTS``.

        Powers the unified Inventory panel — the agent's local scan
        results are merged with whatever the backend already knows
        about so an operator never sees a stale ghost row.
        """
        params: dict[str, Any] = {"limit": _HOSTS_PER_PAGE, "show_adopted": show_adopted}
        if site_id:
            params["site_id"] = site_id
        # By id: a host seen again meanwhile moves to the front, and another one slides
        # onto the next page a second time.
        hosts: dict[str, dict] = {}
        offset = 0
        with self._get_client() as client:
            while len(hosts) < MAX_DISCOVERED_HOSTS:
                response = client.get(
                    "/api/v1/discovery/discovered-hosts",
                    params={**params, "offset": offset},
                    headers=self._get_headers(),
                )
                response.raise_for_status()
                page = response.json()
                known = len(hosts)
                hosts.update({host["id"]: host for host in page})
                if len(page) < _HOSTS_PER_PAGE or len(hosts) == known:
                    break
                offset += _HOSTS_PER_PAGE
        return list(hosts.values())[:MAX_DISCOVERED_HOSTS]

    def list_drivers(self) -> list[dict]:
        """List available adapter drivers from the backend.

        Backend returns the DRIVER_REGISTRY (driver_id, name, vendor,
        device_types, capabilities). The agent uses this to populate the
        driver-picker dialog when the user wants to override the
        auto-matched driver.
        """
        with self._get_client() as client:
            response = client.get("/api/v1/discovery/drivers", headers=self._get_headers())
            response.raise_for_status()
            return response.json()

    def match_driver(
        self,
        *,
        ip_address: str,
        mac_address: str | None = None,
        vendor: str | None = None,
        device_type: str | None = None,
        open_ports: list[int] | None = None,
        fingerprint_data: dict | None = None,
    ) -> dict:
        """Ask the backend which driver best matches this host."""
        payload: dict[str, Any] = {
            "ip_address": ip_address,
            "open_ports": open_ports or [],
            "fingerprint_data": fingerprint_data or {},
        }
        if mac_address:
            payload["mac_address"] = mac_address
        if vendor:
            payload["vendor"] = vendor
        if device_type:
            payload["device_type"] = device_type
        with self._get_client() as client:
            response = client.post(
                "/api/v1/discovery/match-drivers",
                json=payload,
                headers=self._get_headers(),
            )
            response.raise_for_status()
            return response.json()

    def bulk_adopt_devices(self, devices: list[dict]) -> dict:
        """Adopt up to 100 discovered hosts at once via /discovery/adopt/bulk.

        Each entry must include ip_address, name, site_id. driver_id is
        optional — backend auto-matches against the matching DiscoveredHost
        and falls back to 'generic' for unknowns.
        """
        with self._get_client() as client:
            response = client.post(
                "/api/v1/discovery/adopt/bulk",
                json={"devices": devices},
                headers=self._get_headers(),
            )
            response.raise_for_status()
            return response.json()

    def adopt_device(self, device: dict) -> dict:
        """Adopt the one host the user chose; see :func:`adopt_one_by_one`."""
        with self._get_client() as client:
            return adopt_one_by_one(client, self._get_headers(), [device])

    def devices_a_host_may_be(self, site_id: str, host: dict) -> tuple[dict, list[dict]]:
        """What the server has of a discovered host, and the devices of the site it may be:
        the one it was seen as until it had another address, and the one that has its
        address. An adoption does not ask, only the user knows.

        Not a device that has another MAC address, or whose controller or module names it:
        the server would refuse to make the host that one. Nor any for a host without a MAC
        address, for the same reason."""
        mac = _plain_mac(host.get("mac_address"))
        rows = self.get_discovered_hosts(site_id=site_id)
        if mac:
            rows = [row for row in rows if _plain_mac(row.get("mac_address")) == mac]
        else:
            # The server takes a row without a MAC first, then the one seen last.
            rows = [row for row in rows if row.get("ip_address") == host.get("ip_address")]
            rows.sort(key=lambda row: bool(row.get("mac_address")))
        if not rows or not rows[0].get("mac_address"):
            return {}, []
        row = rows[0]
        known = row.get("known_as") or {}
        ids = {row.get("adopted_device_id")}
        if known.get("ref_type") == "device":
            ids.add(known.get("ref_id"))
        ids.discard(None)
        if not ids:
            return row, []
        return row, [
            device
            for device in self.get_devices(site_id=site_id)
            if str(device.get("id")) in ids
            and not device.get("controller_id")
            and not device.get("external_id")
            and _plain_mac(device.get("mac_address")) in ("", _plain_mac(row["mac_address"]))
        ]

    def get_controllers(self, site_id: str | None = None) -> list[dict]:
        """List controllers (UniFi/MikroTik/OpenWrt/OPNsense/etc.).

        Controllers don't carry a MAC in the schema — match against IP/host
        instead so they get flagged as already-managed during discovery.
        """
        params = {}
        if site_id:
            params["site_id"] = site_id
        return self._get_all("/api/v1/controllers/", params, per_page=100)

    def get_credentials(self, site_id: str | None = None) -> list[dict]:
        """List stored credentials for the adopt-dialog picker.

        Lets the desktop adopt flow attach a credential at adoption time
        (matching the web UI), so a device that needs auth to be fully
        manageable doesn't land credential-less.
        """
        params = {}
        if site_id:
            params["site_id"] = site_id
        with self._get_client() as client:
            response = client.get(
                "/api/v1/credentials", params=params, headers=self._get_headers(),
            )
            response.raise_for_status()
            data = response.json()
            # Endpoint returns {items: [...]} — normalize to a list.
            if isinstance(data, dict):
                return data.get("items", data.get("data", []))
            return data or []

    def push_device(self, device_data: dict) -> dict:
        """Push a single device to FreeSDN."""
        with self._get_client() as client:
            response = client.post("/api/v1/devices", json=device_data, headers=self._get_headers())
            response.raise_for_status()
            return response.json()

    def create_device(self, site_id: str, device: dict) -> dict:
        """
        Create a device in FreeSDN.

        Args:
            site_id: The site UUID to add the device to
            device: Device data from scan result (ip_address, mac_address, vendor, etc.)

        Returns:
            Created device data from API
        """
        # Map device type from scan result to API enum
        type_mapping = {
            "switch": "switch",
            "router": "router",
            "access_point": "ap",
            "ap": "ap",
            "camera": "camera",
            "nvr": "nvr",
            "voip": "voip",
            "voip_phone": "voip",
            "unknown": "unknown",
        }

        device_type = device.get("device_type", "unknown")
        mapped_type = type_mapping.get(device_type.lower(), "unknown") if device_type else "unknown"

        # Normalize MAC address to XX:XX:XX:XX:XX:XX format
        mac_address = device.get("mac_address")
        if mac_address:
            # Remove any existing separators and convert to uppercase
            mac_clean = mac_address.replace(":", "").replace("-", "").replace(".", "").upper()
            if len(mac_clean) == 12:
                # Format as XX:XX:XX:XX:XX:XX
                mac_address = ":".join([mac_clean[i:i+2] for i in range(0, 12, 2)])
            else:
                mac_address = None  # Invalid MAC, don't send it

        # Build the device payload for API
        # Note: Field names match the Device model in backend
        payload = {
            "site_id": site_id,
            "name": device.get("hostname") or device.get("ip_address", "Unknown Device"),
            "vendor": device.get("vendor") or "Unknown",
            "device_type": mapped_type,
            "capabilities": [],  # List of capability strings
            "vendor_data": {
                "discovery_source": "freesdn-agent",
                "protocols": device.get("protocols", []),
            },
        }

        # Only include optional fields if they have values
        # Backend uses ip_address and mac_address (not ip/mac)
        ip_address = device.get("ip_address")
        if ip_address:
            payload["ip_address"] = ip_address

        if mac_address:
            payload["mac_address"] = mac_address

        hostname = device.get("hostname")
        if hostname:
            payload["hostname"] = hostname

        model = device.get("model")
        if model:
            payload["model"] = model

        logger.info(f"Creating device with payload: {payload}")

        with self._get_client() as client:
            response = client.post("/api/v1/devices", json=payload, headers=self._get_headers())
            if response.status_code >= 400:
                # Log the error response for debugging
                try:
                    error_body = response.json()
                    logger.error(f"API error response: {error_body}")
                except Exception:
                    logger.error(f"API error response (raw): {response.text}")
            response.raise_for_status()
            return response.json()

    def push_topology_edges(self, edges: list[dict], site_id: str) -> dict:
        """Push LLDP/CDP edges captured during a GUI-mode brief sniff.

        Mirrors push_discovery_results but for the topology table.
        Edges are deduped server-side by
        (site_id, local_interface, neighbor_chassis_id, neighbor_port_id).
        """
        # Strip the internal _seen_at field; backend doesn't store it
        clean = [
            {k: v for k, v in e.items() if not k.startswith("_") and v is not None}
            for e in edges
        ]
        if not clean:
            return {"created": 0, "updated": 0, "skipped": 0}
        with self._get_client() as client:
            response = client.post(
                "/api/v1/discovery/topology-edges/batch",
                json={"site_id": site_id, "edges": clean},
                headers=self._get_headers(),
            )
            response.raise_for_status()
            return response.json()

    def push_discovery_results(self, results: list[dict], site_id: str) -> dict:
        """Push discovery results to FreeSDN's POST /api/v1/discovery/results.

        Pass-through: caller is expected to have already shaped each
        host dict via ``main_window._results_to_payload`` (or similar)
        so that ``discovered_via`` / ``open_ports`` / ``services`` /
        ``mdns_services`` / ``ssdp_info`` / ``lldp_*`` are populated.
        Backend Pydantic will silently drop any keys it doesn't know.

        Returns the upsert summary: ``{created, updated, skipped, site_id}``.
        """
        with self._get_client() as client:
            response = client.post(
                "/api/v1/discovery/results",
                json={"results": results, "site_id": site_id},
                headers=self._get_headers(),
            )
            response.raise_for_status()
            return response.json()

    def search_devices(self, search: str, site_id: str | None = None) -> list[dict]:
        """
        Search devices by name, hostname, IP, or MAC address.

        Args:
            search: Search term (can be MAC address, IP, hostname, etc.)
            site_id: Optional site ID to restrict search

        Returns:
            List of matching devices
        """
        params = {"search": search}
        if site_id:
            params["site_id"] = site_id
        return self._get_all("/api/v1/devices", params, per_page=500)

    def check_devices_exist(self, mac_addresses: list[str], site_id: str | None = None) -> dict[str, dict]:
        """
        Check which MAC addresses already exist in the database.

        Args:
            mac_addresses: List of MAC addresses to check
            site_id: Optional site ID to restrict search

        Returns:
            Dict mapping MAC addresses to device info (empty if not found)
        """
        result = {}

        # Normalize MACs for comparison
        def normalize_mac(mac: str) -> str:
            if not mac:
                return ""
            clean = mac.replace(":", "").replace("-", "").replace(".", "").upper()
            if len(clean) == 12:
                return ":".join([clean[i:i+2] for i in range(0, 12, 2)])
            return mac.upper()

        # Fetch all devices from the site (more efficient than individual lookups)
        devices = self.get_devices(site_id=site_id)

        # Handle paginated response
        if isinstance(devices, dict):
            devices = devices.get("items", devices.get("data", []))

        # Build a lookup by normalized MAC
        db_macs = {}
        for device in devices:
            mac = device.get("mac_address")
            if mac:
                db_macs[normalize_mac(mac)] = device

        # Check each MAC
        for mac in mac_addresses:
            normalized = normalize_mac(mac)
            if normalized in db_macs:
                result[mac] = db_macs[normalized]

        return result
