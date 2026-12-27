"""
Configuration management for FreeSDN Agent.

Handles persistent storage of user preferences and connection settings.
"""

import json
import logging
import os
import stat
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from appdirs import user_config_dir
from pydantic import BaseModel, Field, field_validator

from freesdn_agent import __app_name__

logger = logging.getLogger(__name__)


def has_credentials(url: str) -> bool:
    """True when ``url`` carries a user name or password (``https://user:pw@host``)."""
    return "@" in urlsplit(url).netloc


def without_credentials(url: str) -> str:
    """``url`` without a user name or password, for storing, logging and showing.

    The agent signs in with its own login and key; a user name and password in the
    server address were written to the config file (readable by other local users)
    and into the logs, and httpx sent them as Basic auth in place of the agent's own
    Authorization header, so such an address never worked (security review 2026-12-12).
    """
    parts = urlsplit(url)
    if "@" not in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


def _write_whole(path: Path, text: str) -> None:
    """Put ``text`` at ``path`` in one step.

    A full disk or a power cut in the middle of writing the file itself left half of it,
    and the agent then started as one that was never registered. The file keeps the mode
    and the owner it has; a new one gets the usual mode.
    """
    path = path.resolve()  # a link keeps pointing at its file
    keep = path.stat() if os.name == "posix" and path.exists() else None
    mode = stat.S_IMODE(keep.st_mode) if keep else 0o666
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if keep:
            with suppress(PermissionError):  # only root can give a file away
                os.chown(tmp, keep.st_uid, keep.st_gid)
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with suppress(OSError):
            tmp.unlink()
        raise


class FreeSDNConnection(BaseModel):
    """FreeSDN server connection settings."""

    url: str = ""
    site_id: str | None = None
    site_name: str | None = None
    #: The http:// address for which somebody said yes to a sign-in in the clear.
    in_the_clear_to: str = ""
    # Note: Tokens stored in system keyring, not config file

    @field_validator("url")
    @classmethod
    def _no_credentials(cls, value: str) -> str:
        return without_credentials(value)


class ScanSettings(BaseModel):
    """Default scan settings."""

    timeout: float = 3.0
    concurrency: int = 50

    # Basic discovery scanners
    enable_arp: bool = True
    enable_icmp: bool = True
    enable_ports: bool = True
    enable_http: bool = True
    enable_banner: bool = True

    # Protocol-specific scanners
    enable_onvif: bool = True
    enable_sadp: bool = True
    enable_snmp: bool = True
    enable_netbios: bool = True
    enable_sip: bool = False
    enable_mdns: bool = False
    enable_ssdp: bool = False


class UISettings(BaseModel):
    """UI preferences."""

    theme: str = "system"  # "system", "dark", or "light"
    window_width: int = 1100
    window_height: int = 750
    window_x: int | None = None
    window_y: int | None = None
    show_known_devices: bool = True
    auto_push_new: bool = False


class DaemonConfig(BaseModel):
    """Daemon-mode configuration for headless agent."""

    agent_id: str = ""
    server_url: str = ""
    websocket_url: str = ""
    #: Not a setting: what ``register`` wrote there. An address that differs was set by hand.
    registered_websocket_url: str = ""
    site_id: str = ""
    heartbeat_interval: int = Field(default=30, ge=10, le=3600)
    reconnect_delay: int = Field(default=5, ge=1, le=300)
    reconnect_max_delay: int = Field(default=300, ge=10, le=3600)
    log_level: str = "INFO"
    log_file: str = ""
    log_max_size_mb: int = Field(default=50, ge=1, le=1024)
    log_backup_count: int = Field(default=5, ge=0, le=100)
    auto_update_enabled: bool = True
    auto_update_interval: int = Field(default=3000, ge=300, le=86400)  # 5min-24h
    auto_update_channel: str = "stable"  # "stable" | "beta"
    # require a valid ECDSA signature before installing any auto-update.
    # Default ON — an unsigned release is refused (a swapped binary+checksum proves
    # nothing without the backend's private key). Disable ONLY for a legacy/fully
    # trusted server that cannot sign.
    auto_update_require_signature: bool = True
    # optional SHA-256 fingerprint (hex) of the backend's release-signing
    # PUBLIC key, pinned at install. When set, the fetched public key must match it
    # — defeating a compromised public-key endpoint swapping in its own key.
    release_public_key_sha256: str | None = None

    @field_validator("server_url", "websocket_url", "registered_websocket_url")
    @classmethod
    def _no_credentials(cls, value: str) -> str:
        # As it is compared everywhere: a space in front or "HTTPS" hid what it is.
        scheme, separator, rest = value.strip().partition("://")
        return without_credentials(scheme.lower() + separator + rest if separator else scheme)

    @property
    def websocket_set_by_hand(self) -> bool:
        """Whether ``websocket_url`` is known not to come from the server. Up to 1.0.5
        nothing was noted at the registration, so there it is not known: it counts as set by
        hand unless the agent was registered at https://. If it is a tunnel, the key would go
        to that other address in clear (E1283, E1291)."""
        registered = self.registered_websocket_url
        if not registered:
            encrypted = self.server_url.strip().lower().startswith("https://")
            return bool(self.websocket_url) and not encrypted
        return self.websocket_url != registered


class ScheduleEntry(BaseModel):
    """Scheduled scan definition."""

    #: The server's id for a schedule it pushed; empty for one from local config. A run
    #: reports it, so a rename or a reused name cannot move the run to another schedule.
    id: str = ""
    name: str = ""
    scan_type: str = "quick"
    targets: list[str] = Field(default_factory=list)
    interface: str = ""
    cron: str = ""
    enabled: bool = True


class PassiveConfig(BaseModel):
    """Passive listener configuration."""

    enable_lldp: bool = False
    enable_cdp: bool = False
    enable_snmp_traps: bool = False
    snmp_trap_port: int = Field(default=162, ge=1, le=65535)
    enable_syslog: bool = False
    syslog_port: int = Field(default=514, ge=1, le=65535)
    enable_dhcp_watcher: bool = False


class Config(BaseModel):
    """Main configuration model."""

    version: str = "1"
    freesdn: FreeSDNConnection = Field(default_factory=FreeSDNConnection)
    scan: ScanSettings = Field(default_factory=ScanSettings)
    ui: UISettings = Field(default_factory=UISettings)
    daemon: DaemonConfig = Field(default_factory=DaemonConfig)
    schedules: list[ScheduleEntry] = Field(default_factory=list)
    passive: PassiveConfig = Field(default_factory=PassiveConfig)
    recent_interfaces: list[str] = Field(default_factory=list)

    @classmethod
    def get_config_dir(cls) -> Path:
        """Get the platform-specific config directory."""
        config_dir = Path(user_config_dir(__app_name__, "FreeSDN"))
        config_dir.mkdir(parents=True, exist_ok=True)
        return config_dir

    @classmethod
    def get_config_file(cls) -> Path:
        """Get the config file path."""
        return cls.get_config_dir() / "config.json"

    @classmethod
    def _stored(cls) -> "Config | None":
        """What is on disk, or None when there is no file or it cannot be read."""
        config_file = cls.get_config_file()

        if config_file.exists():
            try:
                data = json.loads(config_file.read_text(encoding="utf-8"))
                config = cls.model_validate(data)
                logger.info(f"Loaded config from {config_file}")
                return config
            except Exception as e:
                logger.warning(f"Failed to load config: {e}")
        return None

    @classmethod
    def load(cls) -> "Config":
        """Load configuration from disk or create default."""
        stored = cls._stored()
        if stored is not None:
            return stored

        logger.info("Using default configuration")
        return cls()

    def save(self) -> None:
        """Save configuration to disk."""
        config_file = self.get_config_file()
        # A server address set since loading (the settings dialog assigns it) is
        # stored without a user name or password, as loading reads it.
        self.freesdn.url = without_credentials(self.freesdn.url)
        self.daemon.server_url = without_credentials(self.daemon.server_url)
        self.daemon.websocket_url = without_credentials(self.daemon.websocket_url)
        self.daemon.registered_websocket_url = without_credentials(
            self.daemon.registered_websocket_url
        )

        try:
            _write_whole(config_file, self.model_dump_json(indent=2))
            logger.info(f"Saved config to {config_file}")
        except Exception as e:
            logger.error(f"Failed to save config: {e}")
            raise

    def save_from_window(self) -> None:
        """Save what the window sets, and keep the background agent's part of the file.

        The window holds the file as it was when it opened. ``register`` and
        ``unregister`` change that part while the window is open, and the window's next
        save (closing it is enough) put the old one back: the agent lost its
        registration.
        """
        stored = self._stored()
        if stored is not None:
            self.daemon = stored.daemon
            self.schedules = stored.schedules
            self.passive = stored.passive
        self.save()

    def update(self, **kwargs: Any) -> None:
        """Update config fields and save."""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
        self.save()


# Global config instance (lazy loaded)
_config: Config | None = None


def get_config() -> Config:
    """Get the global configuration instance."""
    global _config
    if _config is None:
        _config = Config.load()
    return _config


def reset_config() -> Config:
    """Reset to default configuration."""
    global _config
    _config = Config()
    _config.save()
    return _config
