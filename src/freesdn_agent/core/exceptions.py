"""
Custom exceptions for FreeSDN Agent.
"""


class AgentError(Exception):
    """Base exception for all agent errors."""
    pass


class ScanError(AgentError):
    """Error during network scanning."""
    pass


class PrivilegeError(AgentError):
    """Insufficient privileges for operation."""
    pass


class ConnectionError(AgentError):
    """Error connecting to FreeSDN server."""
    pass


class AuthenticationError(AgentError):
    """Authentication with FreeSDN failed."""
    pass


class AgentRejected(AuthenticationError):
    """The control plane refused this agent's credentials for good.

    Deliberately distinct from a TRANSIENT refusal -- "Agent is not approved"
    and "Agent is disabled" are states an admin clears in the UI without
    touching the agent, so the WebSocket client keeps retrying those on its
    backoff. This one ("Invalid credentials", "Site mismatch") needs the
    operator to re-register or fix the config, so it is raised out of the
    daemon: a process that exits is something a service manager can report,
    and the alternative was an agent that sat active(running) for ever with a
    dead socket.
    """
    pass


class ConfigurationError(AgentError):
    """Invalid configuration."""
    pass
