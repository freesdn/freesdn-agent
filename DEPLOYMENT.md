# FreeSDN Agent - Deployment runbook

This runbook covers running the agent as a background daemon against a
FreeSDN control plane. The agent does two things:

- Continuously listens for server commands over WebSocket (heartbeats,
  manual scans, schedule updates, restart).
- Fires scheduled scans (cron-based) and pushes results back to the
  control plane.

The GUI (`run.py` / FreeSDN Agent.exe) and the daemon
(`freesdn-agent daemon`) share the same code and config. Use the GUI
for one-off scans. Use the daemon for ongoing unattended operation;
register it on the command line (step 1).

## Prerequisites

- The agent's host must reach the HTTPS URL of the FreeSDN control plane.
  Use its trusted certificate authority; plain HTTP is for local development.
- Raw-socket scans (LLDP, CDP, some ARP variants) need root on Linux
  or Administrator on Windows. Plain ping + TCP-connect scans work
  unprivileged.
- A FreeSDN account that may add agents (site administrator or higher) and
  the UUID of the agent's site: open the site in FreeSDN and take it from the
  address bar.
- Register from this host, with `freesdn-agent register` (step 1). It creates
  the agent in FreeSDN and keeps its id and key here. An agent registered in
  the web UI cannot be used: no command of the agent takes its key.

## 1. Register the agent

From the host that will run the daemon, as the account that will run it. With
the `.deb` that is `freesdn-agent`: use the command under
[Linux (systemd)](#linux-systemd) instead.

```bash
freesdn-agent register \
    --server https://controlplane.example.com \
    --site-id <site-uuid>
```

Prompts for an admin login (your FreeSDN account email + password).
On success it:

1. Calls `POST /api/v1/agents/register` with the host's name + site.
2. Stores `agent_id`, `server_url`, `websocket_url`, `site_id` in
   `~/.config/FreeSDN Agent/config.json` (Linux/macOS) or
   `%LOCALAPPDATA%\FreeSDN\FreeSDN Agent\config.json` (Windows).
3. Saves the agent's API key to the OS keyring (Windows Credential
   Manager / macOS Keychain / Linux Secret Service). A Linux server has no
   keyring: there the key goes to `agent.key` next to `config.json`, mode 600,
   readable by the agent's account only. The key is never printed.

Verify with `freesdn-agent status`.

## 2. Run in foreground (smoke test)

```bash
freesdn-agent daemon
```

You should see:

```
FreeSDN Agent Daemon v1.0.0 starting (agent_id=…, server=…)
Connecting to ws://…/api/v1/agents/ws/<agent_id>
Authenticated: Connected as <agent-name>
Reloading 1 schedule(s)
Loaded schedule '<name>': '<cron>'
Heartbeat service started (every 30s)
```

The schedule list comes from the backend's bootstrap-push on WS
connect - it does NOT need to be in the local config.json. Any
schedule created via the web UI or `freesdn-agent schedule add`
arrives via the same channel and the scheduler hot-reloads. The agent keeps
the list, so its schedules also run after a restart while the server is away.
Schedules in the agent's own `config.json` run beside them.

When a schedule's cron matches, the agent runs the scan and pushes
results to the control plane:

```
Scheduled scan firing: '<name>' (<cron>)
Scan completed: N devices found
Scheduled scan '<name>' completed in <N>s: N device(s)
```

Backend logs (`docker logs freesdn-api | grep schedule`):

```
Persisted scan_result from agent <id>: {'created': X, 'updated': Y, ...}
Recorded schedule run: <name> (status=completed, devices=N)
```

You can verify via the web UI:

- Agents page → Recent Activity panel shows the latest run.
- Sites → Site detail → Agent tab → Scheduled Scans → "Last fired"
  column shows relative time; History icon opens the run dialog.
- Discovery → Discovered Hosts → new IPs appear here.

## 3. Run as a system service

### Linux (systemd)

A server has no desktop keyring, so the agent keeps its key in a file:
`/opt/freesdn-agent/config/FreeSDN Agent/agent.key`, mode 600, owned by the
`freesdn-agent` account. Nothing to set up. The daemon refuses to start if the
file belongs to another account or others can read it. If the service account
does have a running, unlocked Secret Service (its `DBUS_SESSION_BUS_ADDRESS`
passed to both the registration command and the service), the key goes there
instead; a Secret Service that is present but locked is an error, never a reason
to fall back to the file.

If your CA is private, give registration and the service its certificate with
`SSL_CERT_FILE`. For the service, create an override with
`sudo systemctl edit freesdn-agent`:

```ini
[Service]
Environment=SSL_CERT_FILE=/opt/freesdn-agent/config/your-ca.crt
```

```bash
# After successful registration, the status check below and UI approval:
sudo systemctl daemon-reload
sudo systemctl enable --now freesdn-agent.service
sudo systemctl status freesdn-agent.service
journalctl -u freesdn-agent.service -f
```

The unit file lives at `/etc/systemd/system/freesdn-agent.service`. The
packaged `.deb` runs the daemon as the dedicated `freesdn-agent` service
account (not `root`) with `CAP_NET_RAW`. Edit the unit to drop that capability
if you only need ICMP/TCP scans.

Because that account is created without a home directory, the unit pins
`XDG_CONFIG_HOME=/opt/freesdn-agent/config` so the daemon and the `register`
command agree on where the registration lives. **Register as the service
account, not as root** — `sudo freesdn-agent register` writes to
`/root/.config`, which `ProtectHome=true` then hides from the daemon, and it
will report "Agent not registered":

```bash
sudo -u freesdn-agent env XDG_CONFIG_HOME=/opt/freesdn-agent/config \
  /opt/freesdn-agent/bin/freesdn-agent register \
    --server https://freesdn.example.com --site-id <site-uuid>
```

Run `status` with the same user and environment and require `Stored in key file`
(or `Stored in keyring`) before starting the service. If registration says it
could not save the agent key, the daemon cannot authenticate: delete the agent in
FreeSDN (Agents), fix the cause it names and register again. The unit supplies
`CAP_NET_RAW` as an ambient capability.
Do not apply `setcap` directly to the frozen one-file executable: that prevents
its child process from validating its parent through `/proc` on Linux.

### Windows (NSSM)

Register the daemon as a Windows service with [NSSM](https://nssm.cc).
From an elevated PowerShell:

```powershell
nssm install FreeSDNAgent "C:\Path\To\freesdn-agent.exe" daemon
nssm set FreeSDNAgent AppStdout "C:\ProgramData\FreeSDN\agent.log"
nssm set FreeSDNAgent AppStderr "C:\ProgramData\FreeSDN\agent.log"
nssm set FreeSDNAgent ObjectName .\<account> <password>
nssm start FreeSDNAgent
```

`<account>` is the Windows account that ran `freesdn-agent register`. The settings
and the agent key belong to that account; the account a service gets by default
(LocalSystem) cannot read them, and the daemon then reports "Agent not registered".

Use the name `FreeSDNAgent`: after an update the agent looks for the service by that
name. A service installed as `FreeSDN-Agent`, as this guide said before, is found
too. Leave NSSM's exit action at its default, `Restart`: the agent ends itself after
an update, and NSSM starts the new version. `sc create` does not work for the agent,
with or without that name: it is a console program, and Windows stops it with error
1053.

### macOS

There is no service for macOS yet. Run the daemon as the account that registered the
agent, whose login keychain has the agent key:

```bash
freesdn-agent daemon
```

## 4. Managing schedules

CLI:

```bash
# List existing schedules at this site
freesdn-agent schedule list

# Add one
freesdn-agent schedule add \
    --name lab-quick-4h \
    --cron "0 */4 * * *" \
    --scan-type quick \
    --targets 192.168.1.0/24

# Remove
freesdn-agent schedule remove <schedule-uuid>
```

Web UI: Site detail → Agent tab → Scheduled Scans → "New schedule".

Cron format: standard 5-field (minute hour day month weekday), in UTC, whatever
the time zone of the agent or the server: `0 2 * * *` fires at 02:00 UTC. Minimum
fire interval is 5 minutes - sub-minute crons are loaded but skipped
by the agent's safety check.

## 5. Common issues

### "Agent key not found in the keyring or the key file"

A different account is running the daemon than the one that registered it (on
Linux, registering with plain `sudo` writes to root's own config), or the
keyring backend changed. Re-register as the account that runs the daemon:

```bash
freesdn-agent unregister
freesdn-agent register --server ... --site-id ...
```

### Schedule loaded but never fires

- The cron expression is read in UTC, not in local time.
- Check that the cron expression matches more than once per 5 minutes
  in calendar terms (e.g. `* * * * *` fires too often and gets
  silently dropped).
- A schedule whose time passed while the agent was stopped, or while the
  machine slept for longer than five minutes, is not run later. The log
  says which time was missed after a sleep.
- Check `journalctl -u freesdn-agent.service` for "Schedule … fires
  too frequently" warnings.

### Schedule fires but results don't appear in the web UI

- Confirm the agent's WS connection stayed up through the scan. Look
  for "Reconnecting in Ns" lines in the daemon log - if the WS
  dropped during the scan, the `scan_result` send goes to a stale
  queue.
- Backend log: `docker logs freesdn-api | grep scan_result` should
  show a "Persisted scan_result" line for each run.
- Schedule names are case-sensitive when matching to record the run.
  If you renamed a schedule mid-fire, the run will persist devices
  but skip the schedule-run insert.

### Multiple agents at the same site

The backend's `push_schedules_to_agents` fans schedule changes out to
every connected agent at the site. To pin a schedule to one specific
agent, set `agent_id` when creating it (via API or "Agent" dropdown
on the new-schedule dialog when it ships). Pinned schedules only
reach that agent; site-wide schedules reach every connected agent at
the site.

## 6. Uninstall

```bash
sudo systemctl disable --now freesdn-agent.service
sudo rm /etc/systemd/system/freesdn-agent.service
freesdn-agent unregister  # removes the key (keyring or key file) + clears config
```

Web UI: Agents page → row's "..." menu → Delete (soft-deletes the
`RemoteAgent` row; existing discovered_hosts + schedule_runs stay).
