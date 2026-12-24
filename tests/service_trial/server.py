# SPDX-License-Identifier: MIT
"""A stand-in for a FreeSDN server, for the Windows service trial in CI only.

Answers what the agent asks: login, registration, the socket, the update check with a signed
manifest, and the program itself. An update is on offer as soon as ``offers/<version>.exe``
exists. ``GET /trial/state`` says what the server has seen. Never use it for anything else:
every login is let in.
"""

import argparse
import asyncio
import base64
import datetime
import hashlib
import json
import secrets
import ssl
from pathlib import Path
from typing import Any

from aiohttp import WSMsgType, web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

API = "/api/v1"
KEY = ec.generate_private_key(ec.SECP256R1())
PEM = KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)


def certificate(folder: Path) -> ssl.SSLContext:
    """A certificate for ``localhost`` that is its own root; ``ca.crt`` is for the agent."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    (folder / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = serialization.PrivateFormat.PKCS8
    (folder / "server.key").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, private, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "ca.crt", folder / "server.key")
    return context


class Trial:
    def __init__(self, folder: Path, port: int) -> None:
        self.offers, self.port = folder / "offers", port
        self.offers.mkdir(exist_ok=True)
        self.agent_id, self.agent_key = "", ""
        self.state: dict[str, Any] = {
            "connected": False, "connects": 0, "refused": 0, "version": "", "reports": [],
        }  # fmt: skip

    async def token(self, _request: web.Request) -> web.Response:
        return web.json_response({"access_token": "trial", "token_type": "bearer"})

    async def register(self, _request: web.Request) -> web.Response:
        self.agent_id = "00000000-0000-4000-8000-000000000001"
        self.agent_key = secrets.token_urlsafe(32)
        socket = f"wss://localhost:{self.port}{API}/agents/ws/{self.agent_id}"
        answer = {
            "agent_id": self.agent_id,
            "agent_key": self.agent_key,
            "websocket_url": socket,
            "release_key_sha256": hashlib.sha256(PEM).hexdigest(),
        }
        return web.json_response(answer, status=201)

    async def public_key(self, _request: web.Request) -> web.Response:
        return web.Response(body=PEM, content_type="application/x-pem-file")

    async def check(self, request: web.Request) -> web.Response:
        if request.headers.get("X-Agent-Key") != self.agent_key or not self.agent_key:
            return web.json_response({"detail": "Unauthorized"}, status=401)
        self.state["version"] = running = request.query["current_version"]
        offers = sorted(self.offers.glob("*.exe"), key=lambda p: _version(p.stem))
        if not offers or _version(offers[-1].stem) <= _version(running):
            return web.json_response({"update_available": False, "latest_version": running})
        version = offers[-1].stem
        digest = hashlib.sha256(offers[-1].read_bytes()).hexdigest()
        manifest = {
            "agent_type": "daemon", "channel": "stable", "digest": digest,
            "platform": "windows", "v": 1, "version": version,
        }  # fmt: skip
        signed = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        answer = {
            "update_available": True,
            "latest_version": version,
            "download_url": f"{API}/agents/releases/{version}/binary",
            "checksum_sha256": digest,
            "signature": base64.b64encode(KEY.sign(signed, ec.ECDSA(hashes.SHA256()))).decode(),
            "manifest": manifest,
        }
        return web.json_response(answer)

    async def binary(self, request: web.Request) -> web.StreamResponse:
        names = {path.stem: path for path in self.offers.glob("*.exe")}
        return web.FileResponse(names[request.match_info["version"]])

    async def socket(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=20)
        await ws.prepare(request)
        first = await ws.receive_json(timeout=15)
        if first.get("agent_key") != self.agent_key or not self.agent_key:
            self.state["refused"] += 1
            await ws.close(code=4001)
            return ws
        await ws.send_json({"type": "auth_success", "message": "Connected as trial"})
        self.state["connected"], self.state["connects"] = True, self.state["connects"] + 1
        async for message in ws:
            if message.type is not WSMsgType.TEXT:
                break
            data = json.loads(message.data)
            if data.get("type") in ("action_result", "device_event"):
                self.state["reports"].append(data.get("payload"))
        self.state["connected"] = False
        return ws

    async def seen(self, _request: web.Request) -> web.Response:
        return web.json_response(self.state)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    trial = Trial(args.folder, args.port)
    app = web.Application()
    app.router.add_post(f"{API}/auth/token", trial.token)
    app.router.add_post(f"{API}/agents/register", trial.register)
    app.router.add_get(f"{API}/agents/releases/public-key", trial.public_key)
    app.router.add_get(f"{API}/agents/updates/check", trial.check)
    app.router.add_get(f"{API}/agents/releases/{{version}}/binary", trial.binary)
    app.router.add_get(f"{API}/agents/ws/{{agent}}", trial.socket)
    app.router.add_get("/trial/state", trial.seen)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", args.port, ssl_context=certificate(args.folder)).start()
    print("ready", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
