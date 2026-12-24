# FreeSDN Agent

Site-local discovery daemon for the [FreeSDN](https://freesdn.org) platform.

**License:** MIT &nbsp;|&nbsp; **Releases:** [GitHub Releases](https://github.com/freesdn/freesdn-agent/releases) (checksummed) &nbsp;|&nbsp; **Core:** [github.com/freesdn/freesdn](https://github.com/freesdn/freesdn)

---

## What it does

The agent runs on a host inside your network and handles the discovery work
that a containerized backend cannot: Layer 2 scans, raw-socket protocols, and
passive traffic listeners that need access to the actual wire.

- **Active scanning** - ARP, ICMP, TCP port, ONVIF WS-Discovery (cameras),
  Hikvision SADP, NetBIOS/SMB, SIP, mDNS, SSDP
- **Discovery push** - found hosts upserted into the FreeSDN backend,
  de-duplicated by site + MAC, auto-routed to the correct site by subnet match
- **Adoption** - operators promote a discovered host into a managed device row
  from the web UI or CLI; the agent suggests the driver
- **Scheduled scans** - cron-based, managed from the web UI, delivered to the
  agent over WebSocket on change
- **Passive topology** - LLDP listener (daemon mode) pushes Layer 2 edges to
  the topology view
- **Auto-update** - the agent checks for new releases on a configurable
  interval, downloads the binary, verifies SHA-256 and an ECDSA-P256
  signature from the server, stages, and restarts with a rollback marker

All of this is reflected in the FreeSDN web UI: the Agents page shows
connection state, recent runs, discovered hosts, and topology edges per
agent. Per-agent Prometheus metrics are also available.

## Install

Download from the
[Releases page](https://github.com/freesdn/freesdn-agent/releases).
Verify what you downloaded before running it - see
[Release integrity](#release-integrity) below.

Linux x86-64 gets a Debian package; Windows x86-64 and macOS Apple Silicon
(ARM64) ship as standalone binaries. The macOS daemon is experimental.
There is no MSI and no `.pkg` installer yet.

**Linux (deb)**

```bash
sudo dpkg -i freesdn-agent_*.deb
# Register as the service's account, not as root:
sudo -u freesdn-agent env XDG_CONFIG_HOME=/opt/freesdn-agent/config \
  /opt/freesdn-agent/bin/freesdn-agent register \
    --server https://freesdn.example.com --site-id <uuid>
# Approve the agent in the FreeSDN UI, then:
sudo systemctl enable --now freesdn-agent
```

The package installs a systemd unit that runs as a dedicated `freesdn-agent`
service user with `AmbientCapabilities=CAP_NET_RAW`, not as root. Register as
that user, with the command above: the service cannot read what root registered.
A server needs no keyring. The agent keeps its key in
`/opt/freesdn-agent/config/FreeSDN Agent/agent.key`, mode 600, which only that
user can read. To check it, run `status` in the same way as `register`: it says
`Stored in key file`. More in the
[Linux service runbook](DEPLOYMENT.md#linux-systemd).

**Windows (standalone binary)**

```powershell
# Download win64-freesdn-agent.exe (or win64-freesdn-agent-gui.exe), then:
.\win64-freesdn-agent.exe register --server https://freesdn.example.com --site-id <uuid>
# Run in the foreground to verify. To run it as a Windows service, see DEPLOYMENT.md.
.\win64-freesdn-agent.exe daemon
```

**macOS (standalone binary)**

```bash
chmod +x macos-freesdn-agent
./macos-freesdn-agent register --server https://freesdn.example.com --site-id <uuid>
./macos-freesdn-agent daemon
```

Run both commands as the same user: the agent's key is in that user's login
keychain, which has to be unlocked. There is no macOS service yet.

macOS binaries are not notarised, so Gatekeeper will block the first run.
Clear the quarantine attribute yourself if you accept that:
`xattr -d com.apple.quarantine macos-freesdn-agent`.

The `register` command prompts for your FreeSDN admin credentials, creates the
agent in FreeSDN, and stores the agent's key where only the account that
registered can read it:

- **Windows:** in that account's Credential Manager. A Windows service has to run
  under the same account.
- **macOS:** in that user's login keychain.
- **Linux:** in the file `agent.key` next to `config.json`, mode 600. The daemon
  refuses to start if others can read the file. On a desktop with a keyring
  (Secret Service) the key goes there instead. If that keyring is locked,
  `register` reports an error and does not use the file.

The key is not in `config.json`, and it is never printed.

After registering, approve the agent in the web UI under Site - Agent tab.

## Release integrity

Two different mechanisms protect two different paths. Do not confuse them.

**Downloads from this Releases page are checksummed, and from the release
after v1.0.4 on, attested.** Every binary has a `.sha256` sidecar, and a
combined `SHA256SUMS.txt` covers all of the release assets including the
`.deb` and the SBOM. Verify with:

```bash
sha256sum -c SHA256SUMS.txt
```

A checksum served from the same host as the file it describes proves the
download was not corrupted; it does not prove the host was not compromised.
Each file of a release after v1.0.4 also has a GitHub build provenance
attestation. It is signed through Sigstore with the release workflow's own
identity, with no long-lived key, and shows that this repository's release
workflow built the file, and from which commit. Check it with the GitHub CLI:

```bash
gh attestation verify linux-amd64-freesdn-agent --repo freesdn/freesdn-agent
```

There are still no detached publisher signatures, no cosign bundles and no
PGP signatures on these artifacts, and the binaries are not code-signed.

**The in-app auto-update feed is genuinely signed.** When your own FreeSDN
instance serves a release to the agents it manages, it signs the binary with
ECDSA-P256 and the agent verifies that signature before staging the update. The
verification key is served by your instance at
`GET /api/v1/agents/releases/public-key`, independent of the binary itself, so a
compromised download source cannot swap binary and signature together without
also controlling the signing key.

## CLI quick reference

```
freesdn-agent register   --server URL --site-id UUID
freesdn-agent status
freesdn-agent daemon                  # run in foreground (or under a service manager)
freesdn-agent unregister

freesdn-agent scan --type quick --targets 192.168.1.0/24
freesdn-agent list-discovered
freesdn-agent adopt 192.168.1.50
freesdn-agent adopt all

freesdn-agent schedule list
freesdn-agent schedule add --name nightly --cron "0 2 * * *" --targets 10.0.0.0/24
```

Schedules created here sync to the FreeSDN backend. Schedules created in
the web UI are pushed to the agent over WebSocket.

## Platforms

| Binary platform | Qualification scope |
|---|---|
| Windows x86-64 | Daemon/desktop builds and tests on the current hosted Windows runner; actual desktop initialization checked. Windows service installation is separate. |
| Ubuntu 22.04+ x86-64 | Built on Ubuntu 22.04; actual daemon package/service and controller connection exercised on Ubuntu 24.04. Desktop initialization checked. |
| macOS Apple Silicon (ARM64) | Experimental daemon, built and tested on the current hosted macOS runner. No Intel binary, notarization, launchd or older macOS acceptance. |

Source installation on another OS or architecture does not establish binary
compatibility or expand this scope.

Raw-socket scans (LLDP, some ARP variants) need Administrator on Windows or
root on Linux/macOS. Plain ping and TCP-connect scans work without elevated
privileges.

## Documentation

Full deployment runbook, troubleshooting guide, and config reference:
[AGENT.md](AGENT.md) and [DEPLOYMENT.md](DEPLOYMENT.md) in this repo.

## Contributing

FreeSDN is developed in-house by the small team that runs it in production
and does not accept external code contributions; this repo follows the same
policy. Bug reports and real-hardware field reports are welcome via GitHub
Issues. Two optional ways to support development: donate hardware
(`hardware@freesdn.org`), or fuel the build - the team builds and reviews with
AI tooling, so gifting a Claude or OpenAI Codex subscription
(`fuel@freesdn.org`) directly funds that work. See the
[core CONTRIBUTING guide](https://github.com/freesdn/freesdn/blob/main/CONTRIBUTING.md)
for the full reasoning.

## License

MIT. See [LICENSE](LICENSE). The FreeSDN core that this agent connects to is
[AGPL-3.0-only](https://github.com/freesdn/freesdn/blob/main/LICENSE).
