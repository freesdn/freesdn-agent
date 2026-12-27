# Changelog

All notable changes to the FreeSDN Agent are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.7] - 2026-12-27

One device on the network can no longer spoil a scan, and the agent's key keeps to the
encrypted way. It works with an older server, and a new server works with older agents.

### Security

- **A tunnel that works keeps the agent's key off the network.** An agent registered at
  an `http://` address, with a tunnel in its `websocket_url`, went on at the `http://`
  address after one drop of the tunnel, and its update check always went there. Once the
  server has let the agent in through the tunnel, it now uses only the tunnel until it is
  restarted, for updates too. Before that it still tries the `http://` address when the
  tunnel does not answer, or the server does not let it in there.
- **An agent registered at an `https://` address connects with `wss://`.** One that was
  registered with 1.0.4 or earlier could have a `ws://` address in its config, from a
  server that does not know of the TLS in front of it, and sent its key there in clear.
  That address is now used with `wss://`, and the log says so. If it names the host the
  agent was registered at, the port of the registration is used, also when registering.
  An address of the agent's own machine stays as it is. If it names another host that has
  no TLS at that port, set the server's `PUBLIC_BASE_URL` to its `https://` address and
  register the agent again.
- **The desktop app asks before it signs in over `http://`,** as the command line does.
  It asks once for each address; until then it does not connect by itself there.
- **No device can hold a scan any more.** A web page without an end is read for 20 seconds
  and 512 KB at most, and the camera searches end although somebody keeps answering.
- **No device can push the others out of a scan's result.** One that answered an mDNS
  question with thousands of made-up hosts made the report larger than the server takes,
  and everything the scan had found was lost. The hosts that other scanners found are now
  sent first, one device can name 256 hosts at most, and what does not fit is left out.
  A device that floods a search with answers does not end it for the others: 500 answers
  of each sender are read, and also when it sends under hundreds of addresses, the first
  ones of every other device.
- **What a device calls itself starts no line of its own in the log,** and a long SNMP
  description is cut before it is searched.
- **The name of a device is shown as text** in the tooltip of the inventory, also when it
  looks like HTML.
- **The address in the install commands belongs to nobody.** They named a domain that
  somebody could have registered. They now say `freesdn.example.com`.

### Fixed

- **A full scan of an ordinary network ends in time.** It took more than eight minutes for
  254 addresses, and "Run scan" gives it five unless you change that: it ended as failed,
  with what it had found until then. It now takes about three and a half minutes, because
  it waits for 150 silent addresses at once. If you set fewer than 50 in the settings of
  the desktop app, your number still counts.
- **A stop during an update no longer blames the new version.** `systemctl stop` also
  ends the trial of a new version, and the server was told that it does not start on this
  machine. The next start of the agent now tries it again.
- **A second update keeps the only good program.** After an update that could not be taken
  back, the backup of the next one replaced the last program that worked.
- **"Unified" is not UniFi.** A web page with that word, FreeSDN's own among them, was
  listed as a device by Ubiquiti. A page that only says Ubiquiti keeps its maker and is no
  longer taken for a UniFi controller.
- **A character that the output cannot hold no longer costs the log line.** With its output
  in a file, as a Windows service has it, the agent wrote an error instead of the line, and
  a command could end there. Such a character is now written as its number.

## [1.0.6] - 2026-12-24

An agent that stays online and says when something is wrong. It works with an older
server, and a new server works with older agents.

### Added

- **An account with a second factor can register an agent and use the desktop app.**
  Both ask for the code. The app does not keep the code: after a restart, click
  Connect and enter a new one.

### Fixed

- **A busy syslog no longer takes the agent offline.** It passed on more lines than
  the server takes from one agent, and its heartbeats waited behind them. It now stays
  below the server's limit and sends heartbeats first. What it has to leave out is
  counted: `freesdn-agent status` and the log show how much.
- **An agent on another machine reaches a server that calls itself `localhost`.** A
  server without a `PUBLIC_BASE_URL` gave the agent an address of the agent's own
  machine. The agent now uses the address it registered at, also when it registered
  with an earlier version. A `websocket_url` you set yourself, for a tunnel, still
  comes first. An agent registered with an earlier version cannot tell whose address
  it is, so it tries the one it was registered at first: register it again and then
  set the tunnel's address. One registered at an `http://` address tries the tunnel's
  first. Its update check, and a try while the tunnel is down, still take the key to the
  `http://` address in clear: register such an agent again at an `https://` address.
- **The agent's key does not go to its own machine first.** With such a `localhost`
  address the agent sent its key to whatever listened there, at every connection. It
  now does that only for an address you set yourself, for an agent that an earlier
  version registered at an `http://` address, or after a start for as long as the server
  cannot be reached. It also waits at most 30 seconds for the answer to its login; a
  program that took the key and said nothing kept it from connecting for good.
- **A listener that fails is started again.** A network link that went down for a
  moment ended the LLDP, CDP, DHCP, syslog or SNMP trap listener until the next start
  of the agent. It is now tried again, after 5 seconds at first and at least every 5
  minutes. `freesdn-agent status` names a listener that does not run, and why, and
  the server is told too.
- **A new version is tried before it replaces the old one.** One that does not start
  on this machine is refused, and the agent goes on with the version it has. The
  server is told why, and the agent tries that version again once a day. Where a rule
  of the system lets the agent start only under its own name, the new version is tried
  in that place, and the agent puts the old one back when it does not start there.
- **Answers to commands go before log lines.** Behind a busy syslog an answer could
  come too late, and the server had given the command up.
- **Neighbours are found over CDP, and shown with their address.** No CDP neighbour
  ever reached the server. The management address and the kind of a neighbour were
  lost, and one with an IPv6 address made the server refuse all the others. Of
  several management addresses an IPv4 one is shown first, and never a MAC address.
- **The desktop app says when it has no connection.** It went on showing "Connected"
  and the last lists. It now shows the reason, and says when a list is not up to date.
- **"Test Connection" tests the server.** It also succeeded when only the web page
  answered.
- **The app says when neighbours of a full scan could not be stored.**
- **Schedules in the agent's own config run beside those of the server.** They ended
  at the first connection. The server's schedules now also run after a restart while
  the server is away.
- **No scheduled scan is lost between two minutes.** The scheduler could step over
  the minute of a schedule. When the machine slept for longer than five minutes, the
  log says which time was missed.
- **Stopping the service lets it finish.** A stop during a scan could lose what
  waited for the server, and leave the scan running. What the scan found until then
  is sent, with the word that it was stopped, before the connection is closed.
- **An update task that was refused fails and says why.** It read as completed.
- **A release that is refused is not downloaded first.** An agent without a pinned
  key loaded the whole file at every check.
- **A pre-release is older than its version.** An agent on 1.0.6-beta.2 did not take
  1.0.6.

## [1.0.5] - 2026-12-24

Not published on its own: these changes reach you with 1.0.6.

Scans that find what is there, and updates that take effect. In 1.0.4 a scan of
a network often looked at a few addresses only, lost most of what it had found
on the way to the server, and reported nothing at all once it had run for ten
minutes. The Debian package and the Windows service could not finish an
automatic update. Read Upgrading first: the step from 1.0.4 may need one restart
by hand.

### Security

- **Registering needs https.** `register` sent your login and received the
  agent's key over `http://` too, and trusted the update key in such an answer.
  It now refuses `http://` unless you pass `--allow-http`, and then takes no
  update key from the answer. `--release-key-sha256` pins the key you give it.
- **A stable agent installs stable releases only.** It also took a signed
  pre-release. FreeSDN offers its agents no pre-releases, so an agent on the beta
  channel gets the stable releases too.
- **A server address with a user name or a password in it is refused.** It was
  saved in the config file, which other users of the machine could read, and
  written to the logs.
- **What a device sends is cleaned before it is stored, sent or logged.** A
  device could put control characters into its banner or its name.
- Addresses that a scanned device or a request from the server names are checked
  before the agent opens them, so neither can lead it to the machine it runs on
  or to a cloud metadata service.

### Fixed

- **A scan covers the network you name.** Port, web, banner, SNMP and NetBIOS
  scans took `192.168.1.0/24` as one address or read only a part of it.
  Networks, ranges, lists and excluded addresses now work in every scanner, with
  at most 65,536 addresses for each target.
- **Seven scanners return devices again.** The ONVIF, SADP, RTSP, SIP, mDNS, SSDP
  and DNS scanners of 1.0.0 to 1.0.4 returned no device at all, whatever answered
  them. Each result failed inside the agent, and most of them left no trace
  outside its debug log.
- **What a scan finds arrives.** Open ports, page titles, server names and
  service details were lost on the way to the server, and a host came back once
  for each scanner. There is now one entry for each host, with everything that
  is known about it. Two devices that share an address stay two.
- **A long scan is not lost.** The agent ended a scan after ten minutes and
  reported nothing. The limit is now 30 minutes, and what was found by then is
  sent, with the reason why the scan ended. FreeSDN gives agents up to 1.0.4 a
  quick scan when you ask for a full one, because of this limit.
- **Hosts, MAC addresses and names that were missed.** The ping scan depended on
  the language of the system and on the `arp` command, which many servers do not
  have. NetBIOS names were read from the wrong place in the answer.
- **A result is not lost while the server is away.** Results of scans and
  commands wait in a file next to the agent's key, also over a restart, until
  the server confirms that it has them. Log lines and traps no longer push them
  out.
- **Schedules do what they show.** The agent answers with the schedules it could
  not load and why, and each run stays with its schedule when you rename it. The
  times of a schedule are UTC, and the documentation now says so.
- **A scan type the agent does not know is an error.** It ran a quick scan
  without a word. "deep" is the same as "full".
- **An update of the Debian package takes effect.** The service may not restart
  itself, so the new version was put in place and the old one went on running.
  Installing a new `.deb` also left the service stopped and disabled.
- **An update of the Windows service takes effect.** Under NSSM the helper that
  should start the service again was ended together with it. The guides also
  gave the service another name than the updater looked for; both are now found.
- **A version that does not run is taken back once, on Windows too.** Windows
  refused to replace the running program, and on every system the next check
  installed the same broken version again. It is now refused until the server
  offers another one, and the server is told. The log names the file to delete
  if you want to try it again. This holds for the updates that 1.0.5 and later
  versions install; for the step from 1.0.4 see Upgrading.
- **Only a crash takes an update back.** Stopping or restarting the service
  within a minute of an update did too, and so did a keyring that was not open
  yet when the service started. A new version that the server refuses from its
  first sign-in on is still taken back, because it may read the wrong key. This
  also holds when the server was away for a while after the update. So is one
  that has never signed in and finds no key for 15 minutes, in four starts in a
  row or more.
- **`freesdn-agent adopt all` leaves out what is a device already** and says why.
  It counted such a host as a failure. It also leaves out a host that may be a
  known device at a new address, because only you can tell.
- **The desktop app asks you about such a host.** When you adopt a single host
  that may be a device you already have, you say whether it is that device, which
  then gets the host's addresses, or another one. When you adopt several hosts at
  once, it is left out and the table shows why.
- **The config file is written in one step**, so a full disk or a power cut does
  not leave half of one. The desktop app keeps the settings of the daemon.
- **The syslog and SNMP trap listeners need no root** when the port you choose
  does not. The agent asked for root before it tried.
- **The desktop app stays signed in.** It signs in again when its session ends,
  offers a refused password only once, so it cannot lock your account, and keeps
  the login when the server has an error.
- **The desktop app shows everything and does not stop.** It read only the first
  page of sites, devices and controllers. It now reads all of them, and up to
  5,000 discovered hosts, in the background. The tray icon shows the connection.
  A full scan no longer ends in the crash window.
- **The Linux daemon runs on a server.** The agent kept its key only in a
  desktop keyring (Secret Service), which a server and the `.deb`'s service
  account do not have: `register` printed the key on the terminal and the daemon
  then refused to start on every headless install. Without any keyring it now
  keeps the key in `agent.key` next to `config.json`, mode 600, readable by the
  agent's account only, and refuses a key file others can read. A keyring that
  exists but is locked is still an error. The key is never printed, and a daemon
  without its key exits with one clear line instead of a traceback.
- **A server scan runs on the target's own network, once.** With explicit
  targets the agent ran every scanner once per interface, Docker bridges
  included, so a /24 was swept four times on the lab host and every host came
  back four times (36 results for 9 addresses); without targets it would have
  swept each Docker network's /16. Explicit targets now pick the interface that
  holds them (or one routed run), and a scan without targets leaves container
  and VPN adapters out.
- **Scans asked for while another runs are queued, not dropped.** A second scan
  used to be refused and reported as finished with no devices found.
- **The agent follows a redirect from its server only on the server's origin.**
  Its login (whose password a 307 or 308 sends again), its API calls (its token)
  and its websocket (its agent key) followed a redirect to any host. A redirect
  is now followed only on the same scheme, host and port, or from HTTP to HTTPS
  on the same host; any other fails with a clear error.
- **A scan reads only the device it scans.** The HTTP service scanner followed a
  device's redirect to any address (a cloud metadata service, another host's
  admin page) and sent what it read to the server; it now follows a redirect
  only on the device's own address. The SSDP scanner fetched whatever
  description URL a device announced; it now fetches it only from the address
  that answered, by address, and follows no redirect.

### Changed

- **The macOS package installs the program only.** The service it set up could
  not read the agent's key. Start the daemon from the account that registered.
- Scans take longer, because they now cover what you ask for. A port scan of a
  /24 takes minutes.

### Upgrading

- **Debian package:** install the new `.deb` by hand. It restarts a registered
  agent. If you let 1.0.4 update itself, it goes on running until the service is
  restarted: `sudo systemctl restart freesdn-agent`.
- **Windows service:** look at the service after the update and start it if it
  is stopped, because 1.0.4 still does this update in its own way. A service
  that you named `FreeSDN-Agent` needs one restart by hand. From this version on
  it restarts itself.
- **Windows and macOS:** run the daemon under the account that registered the
  agent. Another account cannot read its key.
- **If 1.0.5 does not run on a machine,** the agent goes back to 1.0.4, and 1.0.4
  installs 1.0.5 again at its next check, about every 50 minutes. To end this, set
  `auto_update_enabled` to `false` under `daemon` in the agent's `config.json` and
  restart the agent. Set it back to `true` once a later version is out.
- To register a machine again at a server without https, add `--allow-http`.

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
