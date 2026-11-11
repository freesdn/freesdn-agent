# Changelog

All notable changes to the FreeSDN Agent are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.4] - 2026-11-11

Security and reliability. 1.0.3's own weekly check has failed since October on
known vulnerabilities in its dependencies; this release clears them. It also
ships the agent work from late August that never reached a release: automatic
updates that actually keep the new version, release signatures that bind the
version, SNMP identification that reads the device, and a daemon that stops when
the server refuses it. Upgrade if you run 1.0.3 or earlier, and read Upgrading
first: 1.0.3 cannot update itself to 1.0.4.

### Security

- **certifi 2026.10.23** (critical, GHSA-6q48-6c7w-9gw2). It removes the emSign
  root certificates whose intermediate CA keys were compromised. The agent's
  HTTP client to the FreeSDN server verifies TLS against certifi's roots, and
  the binaries bundle certifi, so 1.0.3 would accept a server certificate
  issued under those keys.
- **Python 3.14.10 in the binaries**, which were built on Python 3.12. Its `ssl`
  module also rejects chains signed by those compromised intermediates
  (CVE-2026-115557).
- **Automatic updates verify a signed release manifest against a key pinned at
  registration.** 1.0.3 checked a signature over the binary's SHA-256 and
  nothing else, and never compared the offered version with its own. A server
  without the signing key could re-offer a genuine older release under any
  version number, its signature still valid, and the agent would install it.
  The signature now covers a manifest that binds the digest to the version,
  platform, agent type and channel. The agent checks that manifest against the
  bytes it downloaded and against itself, and installs only a strictly newer
  version.

  1.0.3 also pinned whichever signing key the update feed handed it the first
  time. That proves nothing when the key, binary and signature all come from
  the same server. 1.0.4 takes the key fingerprint from registration, which is
  authenticated and approved by an operator, or from `release_public_key_sha256`
  in its config. Without one, it refuses to update.
- **Spreadsheet formulas in CSV exports.** Every exported value comes from a
  device on the scanned network: hostname from DNS, NetBIOS, mDNS or SNMP;
  vendor, model and serial from SNMP, SSDP, SADP or HTTP banners. A device that
  named itself `=cmd|'/c calc.exe'!A1` landed that string in the export as a
  live formula, and the spreadsheet offered to run it. A cell that starts with
  `=`, `+`, `-`, `@`, a tab or a carriage return now gets a leading apostrophe,
  as in the FreeSDN server's own exports.
- **pyasn1 0.6.5** (CVE-2026-119194 to -119197: CPU exhaustion decoding crafted
  ASN.1). The SNMP scanner and the optional SNMP trap listener decode what
  network devices send with pyasn1, through pysnmp, so a malicious device or
  trap sender could make the agent spin.
- **aiohttp 3.14.5**, past eight advisories against 3.14.3 (CVE-2026-111063 to
  -111066, CVE-2026-111748 to -111750 and CVE-2026-123817). Most are in
  aiohttp's server, which the agent does not run; it uses aiohttp only as a
  client during discovery scans.
- Build only: setuptools 84.2.1 (GHSA-xmj3-9gf7-h52w, a Windows path escape
  when installing legacy wheels). Development only: black 26.10.1.

pip-audit reports no known vulnerabilities in any of the four requirements
files.

### Fixed

- **Automatic updates never stuck, on any platform.**
  - On Linux and macOS the crash window was timed from when the new binary was
    staged. So the first start of a healthy update always fell inside it, and
    the agent rolled itself back. The window now starts at the new binary's
    first start.
  - The daemon also deleted the rollback marker seconds after starting. A
    binary that then crashed later in the window had no way back. The marker
    now stays until the window has passed.
- **Windows automatic updates could never install.** The updater tried to
  overwrite the running executable, which Windows refuses. The error was
  swallowed and the update dropped. It now moves the running binary aside
  first, moves the new one in, and moves the old one back if that fails. The
  restart that followed only stopped the service, which then stayed down until
  someone started it. A detached helper now stops it and starts it again.
- **A failed rollback could leave no agent binary.** The restore moved the
  active binary away before moving the backup in. A failure between the two,
  such as antivirus or a locked file, left nothing to start, and the marker
  needed to try again was deleted. The backup is now copied in and swapped
  atomically, and a failed attempt keeps the marker.
- **Updates that reinstalled themselves forever.**
  - A release labelled `1.0.0.0` counted as newer than a running `1.0.0`, so it
    was downloaded and installed on every check. Versions that differ only by
    trailing zeros now compare equal, the same way the FreeSDN server compares
    them.
  - An upper-case checksum could never match. Checksums now compare
    case-insensitively.
- **Every SNMP device was identified as the community string.** The parser
  returned the first string in the reply, and that is always the community. So
  hostname, model and serial number all read `public` (or your community), in
  the inventory and in CSV exports. No device signature could match, and uptime
  and interface count were always empty. Replies are now decoded with pysnmp. A
  reply must echo the request's random id, answer the OID that was asked, and
  come from the host queried, or it is discarded.
- **A Camera Scan could not be scheduled or started from FreeSDN.** The agent
  advertised it only when scapy was installed, which no released build is, and
  the server refuses a scan type the agent does not advertise. ONVIF and SADP
  need neither scapy nor privileges, and a Full scan ran them all along. Camera
  is now advertised.
- **A refused agent looked healthy forever.**
  - Before: when the server refused the agent, the WebSocket loop stopped
    quietly and everything else kept running. The service showed as running,
    the UI showed the agent offline, and nothing restarted it. That included
    "not approved", which is exactly what you hit when you enable the service
    before approving the agent, as the install steps say.
  - Now "not approved" and "disabled" are retried on the backoff, so the agent
    connects once an admin approves or enables it, with no restart.
  - Invalid credentials, an unknown agent id or a site mismatch stop the
    daemon with exit code 1 and a message saying to register again. Any other
    part of the daemon that stops on its own also shuts it down, so the service
    manager can restart it. The exception is the listener and updater loops,
    which end straight away when they are disabled.
- **The agent ignored the WebSocket URL the server gave it at registration.**
  It rebuilt the URL from the server address with a fixed `/api/v1` path. A
  server with a different API prefix or WebSocket host was dialled at the wrong
  address. The stored URL is now used. Configs written without one fall back to
  the old form.
- **More than 20 messages before authentication finished disconnected the agent
  until it was restarted.** Only that handshake is dropped now, and the agent
  reconnects.
- **Rejected WebSocket handshakes were logged as unexpected errors** with a full
  traceback on every retry, because the agent caught an exception class
  websockets does not raise there. They are now logged as a rejection with the
  HTTP status.
- On shutdown and reconnect, the WebSocket sender and receiver tasks are now
  cancelled and awaited, even when the connection itself is cancelled. Before,
  they could be left running against a closed connection.
- **`register` without `--site-id` always failed.** The server has always
  required a site, but the CLI treated it as optional and the installers'
  instructions left it out. The first command of a fresh install therefore
  failed with a raw validation error. `--site-id` is now required, and a
  rejected registration names the field.
- **The Debian package could not start after a textbook install.**
  - The post-install script put a file capability on the binary. That makes the
    one-file executable's parent process non-dumpable, so its child aborts at
    startup.
  - `sudo freesdn-agent register` wrote the registration to `/root/.config`,
    which the service (running as `freesdn-agent`, with `ProtectHome`) cannot
    see.
  - Now the unit grants `CAP_NET_RAW` as an ambient capability, clears any old
    file capability, and sets `XDG_CONFIG_HOME=/opt/freesdn-agent/config`. The
    post-install message and DEPLOYMENT.md explain how to register as the
    service account, and how to set up the Secret Service that holds the agent
    key.

### Changed

- The Windows desktop app no longer bundles Qt's network module or the separate
  OpenSSL copy that comes with it. The app never used either, and the release
  workflow now checks the built app for both.

### Dependencies

- Runtime: websockets 17.4 (from 16.0), pydantic 2.14.3, cryptography 50.0.2,
  anyio 4.16.0, async-upnp-client 0.49.0, pysnmp 7.1.32, scapy 2.8.0,
  zeroconf 0.154.0, PySide6 6.11.3, and platformdirs 4.14.5 as a direct
  dependency.
- Build: PyInstaller 6.22.3. Both hash-locked build requirement files
  (`requirements-release.txt` for the desktop app, `requirements-daemon-release.txt`
  for the daemon) are regenerated.
- Every new version was published at least 72 hours before it was adopted.

### Release process

- A release candidate is now pushed to a `qualification/<version>` branch
  first. There the release workflow builds, smoke-tests and packages every
  binary exactly as for a release and publishes nothing, and CI runs the tests
  and the dependency audit. The tag is pushed only once all of it is green.
- The release is titled "FreeSDN Agent 1.0.4", without the `v`, like the
  FreeSDN releases. Tags keep the `v`.

### Upgrading

- **Install 1.0.4 by hand.** On Windows, 1.0.3 could not install any update.
  Elsewhere, it cannot verify what FreeSDN 26.09.0 and later sign, so it will
  not install 1.0.4. Use the `.deb`, or the binary for your platform from this
  release.
- **Automatic updates need FreeSDN 26.09.0 or later and a pinned key.**
  - 1.0.4 refuses an update without a signed manifest, which servers before
    26.09.0 do not send. It also refuses one without a pinned key fingerprint.
  - Registering 1.0.4 with FreeSDN 26.09.0 or later pins the key.
  - An agent first registered under 1.0.3 keeps the fingerprint 1.0.3 recorded
    the first time it checked an update signature, if it ever did. Otherwise it
    logs "No trusted release-signing key fingerprint" and does not update.
  - To fix that, register it again or set `release_public_key_sha256` in the
    `daemon` section of its config. Registering again creates a new agent entry
    to approve in FreeSDN; you can remove the old one. Register again too if
    the server's signing key has changed since.
- **Debian package:** the service now reads its registration from
  `/opt/freesdn-agent/config`. If a 1.0.3 agent was registered anywhere else,
  register it again as the service account, as the post-install message shows.
- With systemd's `Restart=always`, an agent the server refuses for good now
  exits, restarts every 10 seconds and logs why, instead of sitting silently
  with no connection.

## [1.0.3] - 2026-08-23

CI only. **The binaries are identical to 1.0.2** -- nothing in the agent itself
changed, and there is no reason to upgrade if you are already on 1.0.2.

### Fixed

- Two tests failed on the public repo's first CI run. They guard the Qt-only
  parts of the CSV export and skipped on `import PySide6` failing -- but on a
  headless runner PySide6 imports perfectly well and then loading a widget dies
  on `libEGL.so.1: cannot open shared object file`. The Python package is
  installed; the system libraries behind it are not. The guard now imports
  QtWidgets, which is the cheapest thing that forces those libraries to load,
  so the tests skip where Qt is unusable instead of failing.

## [1.0.2] - 2026-08-23

Windows. Found by looking at a screenshot of the running GUI rather than at the
code, which is the only way this one surfaces: on Linux the same code is right.

### Fixed

- **The interface list showed adapter GUIDs.** ``netifaces`` returns
  ``{37217669-42DA-4657-A55B-0D995D328250}`` on Windows, and the GUI printed it.
  The daemon already had a registry lookup that turns those into ``Ethernet`` /
  ``Tailscale``, but it was private to the capability advertiser, where the GUI
  -- the only place an operator actually reads these -- could not reach it.

- **Hyper-V and WSL switches were scanned by default.** The filter that keeps
  virtual adapters out of a scan matched against that same GUID, so on Windows
  it never fired once. Measured on a real host: a default Quick Scan covered
  8,443 addresses, of which 254 were the operator's actual LAN and 8,188 were
  two ``vEthernet`` /20s with nothing behind them. Now 254, and the virtual
  adapters arrive unchecked and labelled.

- **A scan that named an interface and gave no targets scanned nothing.** This
  one was never Windows-specific. ``targets = job.targets or [interface]`` handed
  the scanner the interface NAME, and a name parses to zero addresses -- so the
  scan logged "No valid IPs to scan", reported success, and found nothing. Every
  scheduled scan without explicit targets did exactly this. The comment on the
  line already said "default to interface subnet"; now the code does.

### Changed

- The three jobs an interface name was doing -- label, virtual-adapter hint,
  and stand-in for a subnet -- are one implementation in ``utils/netiface.py``,
  and the GUI keeps the identifier and the label as separate fields, because the
  scanners need the first and people need the second. A test fails if the
  registry lookup is ever copied back out.

- 30 more tests (187 to 217). Each fix was verified by reintroducing it.

## [1.0.1] - 2026-08-23

Fix release. Every fault below is present in the shipped v1.0.0 binaries.

Most of these were found by RUNNING the agent against a live controller
rather than by reading it, which is why several had survived a release: they
are not visible in the source, only in what the server answers.

### Fixed

- **Every authenticated CLI command returned 403.** `register`, `list-discovered`,
  `adopt` and `schedule` all failed against any current controller. The OAuth2
  token endpoint returns bearer tokens in the body AND sets the browser session
  cookies; httpx stored them, so each following request carried a bearer header
  *and* a session cookie, which the server refuses on purpose (an attacker able
  to send `Authorization: Bearer garbage` alongside a victim's cookie would
  otherwise bypass CSRF). The agent is not a browser and now drops those cookies.
  `register` had never once completed successfully in any released build.

- **Registration could not be automated.** `getpass` reads the terminal rather
  than stdin, so piping a password did not fail -- it hung, with no output and no
  timeout, which is the worst possible behaviour for the `.deb` postinst that
  prints this command. Credentials are now read from `FREESDN_EMAIL` /
  `FREESDN_PASSWORD` first; prompts remain for interactive use, and a headless
  run with neither set exits with a message instead of blocking.

- **The agent reported its own packaged deployment as unprivileged.** The shipped
  unit runs as `User=freesdn-agent` with `AmbientCapabilities=CAP_NET_RAW` --
  the correct way to run a scanner -- and three separate modules asked
  `os.geteuid() == 0`, which is false for it. The result on a `.deb` install: the
  ARP scanner was never advertised to the control plane and every `REQUIRES_ROOT`
  listener was skipped, including passive LLDP, the daemon's topology source.
  There is now one implementation that reads `CapEff` from `/proc/self/status`.

- **The daemon could not shut down.** Five long-lived loops run under one
  `asyncio.gather` and `stop()` only set a flag, which a loop inside
  `asyncio.sleep(interval)` cannot see. The updater's interval defaults to 3000s
  and permits 86400s, so in practice systemd's `TimeoutStopSec` fired and the
  daemon was SIGKILLed on every restart -- losing the clean WebSocket close,
  killing in-flight work, and blocking `systemctl restart` for the full timeout.
  Measured: stop at 0.3s, exit at 6.0s (heartbeat) and never (updater). Now 0.30s
  and 0.31s.

- **Scheduled scans ran on the wrong days.** The cron parser AND-ed day-of-month
  and day-of-week; POSIX cron ORs them when both are restricted. `0 0 1 * 1`,
  which every operator reads as "the 1st and every Monday", fired only on a 1st
  that was also a Monday -- roughly once every seven months instead of five times
  a month.

- **The minimum-interval guard measured the wrong thing.** It counted firings per
  hour, so `0,1,2,3,4 * * * *` passed a twelve-an-hour limit while running five
  scans in five consecutive minutes. It now measures the actual gap, including
  across the hour boundary.

- **"Export Results..." did nothing.** The menu item carries a Ctrl+E shortcut
  and enables itself after any successful scan; its handler was `pass`. It now
  writes a CSV.


- **`freesdn-agent register` failed against any current controller.** The command
  posted to `/api/v1/auth/login` and read `access_token` from the response, but
  that endpoint returns `BrowserAuthResponse`, which deliberately omits both
  tokens because browsers receive them as httpOnly cookies. The lookup raised an
  uncaught `KeyError`, so the first command an operator runs, the one printed by
  the `.deb` postinst and every doc, ended in a traceback. It now uses the OAuth2
  form-POST at `/api/v1/auth/token`, the same endpoint the interactive login path
  was already migrated to.

- **The self-updater could overwrite a source install's Python interpreter.** The
  update path replaces the file at `sys.executable`, which is the agent binary in
  a PyInstaller build but the user's interpreter under
  `pip install freesdn-agent[daemon]`. Since `auto_update_enabled` defaults to
  true, this needed to fail closed rather than depend on configuration. Both
  `UpdaterService.run()` and `_stage_binary()` now refuse to proceed unless the
  process is a frozen build.

### Security

- **The edge-bridge HTTP proxy followed redirects chosen by the target.**
  `proxy_http` exists because the controller cannot reach an appliance LAN: it
  sends a request spec and the agent executes it there. The controller choosing
  the URL is the entire trust argument -- but a redirect is chosen by the device,
  so "fetch this camera's status page" became "fetch whatever that camera names",
  anywhere on the agent's LAN or a cloud metadata endpoint. Redirects are no
  longer followed; the 3xx and its `Location` are returned to the controller,
  which can decide. The backend's own HTTP clients already refuse redirects for
  exactly this reason.

- **Unbounded values from the wire.** `timeout_seconds: null` satisfied the
  default lookup and reached `asyncio.wait_for(timeout=None)`, which waits for
  ever -- one message pinned a task slot for the life of the process, and the
  agent reports health by counting slots, so it looked progressively busier and
  never recovered. `proxy_http`'s `timeout` and `max_bytes` had no ceiling
  either; `max_bytes` sizes a read into memory. All three are now bounded.


- `pyasn1` 0.6.3 to 0.6.4, closing three high-severity BER/DER decoder
  denial-of-service advisories. `pysnmp` only floors this dependency at
  `>=0.6.3`, so it is now pinned explicitly rather than left to resolution.
- `pysnmp` 7.1.27 to 7.1.28.
- `cryptography` 49.0.0 to 50.0.0 (PKCS#7 `EnvelopedData` Bleichenbacher oracle).
- `aiohttp` 3.14.1 to 3.14.3 (out-of-bounds heap read in the C HTTP parser).

The SNMP trap listener is the only shipped consumer of the `pyasn1` decoder, and
all five passive listeners are disabled by default, so reaching the affected code
required an explicit opt-in plus running as root.

### Changed

- Registration now reports an unexpected server response as a message instead of
  a traceback, and catches `httpx.HTTPError` rather than only
  `httpx.RequestError`.

- The async `FreeSDNClient` drops its session cookies after login, for the same
  reason the CLI does. Its reads were unaffected (CSRF applies to unsafe methods
  only), so every write failed 403 while a connection test and a site list both
  looked healthy. `SyncFreeSDNClient`, which the GUI uses, was never affected --
  it builds a fresh client per call.

- CSV export lives in `utils/export.py` rather than behind the Qt import, so it
  is testable and reusable; PySide6 is an optional extra that CI does not install.

- The test suite grew from 81 to 187 tests, and CI now lints `tests/` as well as
  `src/`. Every fix above was verified by reintroducing it and confirming a test
  catches it.

## [1.0.0] - 2026-07-02

Initial public release: Windows, Linux and macOS daemons, Windows and Linux GUI
builds, a Debian package, and an SBOM, published at
<https://github.com/freesdn/freesdn-agent>.
