"""The window's dialog that adopts hosts, up to the requests it sends.

It sent every adoption as one of many. The server makes no device of a host that may be a
known device at a new address in such a request, so nobody could adopt that host in the
window: not as the device it is, and not as another machine.
"""

from __future__ import annotations

import json

import httpx
import pytest

from freesdn_agent.api.client import SyncFreeSDNClient

CAMERA, HERE, THERE = "02:00:00:00:00:C1", "192.0.2.10", "192.0.2.77"
THIS, OTHER = "It is this device", "It is another device"


def _device(name: str, **more) -> dict:
    """One of the site, named by its id."""
    return {"id": name, "name": name, "ip_address": HERE, "mac_address": None, **more}


class _Server:
    """A site whose front door was adopted by its address, and is seen at another one."""

    def __init__(self):
        self.host = {"id": "h1", "ip_address": THERE, "mac_address": CAMERA}
        self.host |= {"adopted_device_id": "Front door", "known_as": None}
        self.devices = [_device("Front door"), _device("Printer", ip_address=THERE)]
        self.hosts_answer = 200
        self.refused: set[str] = set()
        self.adopted: list[tuple[str, dict]] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        if path == "/discovery/discovered-hosts":
            assert request.url.params["site_id"] == "s1"
            return httpx.Response(self.hosts_answer, json=[self.host])
        if path == "/devices":
            return httpx.Response(200, json={"items": self.devices, "total": len(self.devices)})
        if path == "/credentials":
            return httpx.Response(200, json=[])
        self.adopted.append((path, json.loads(request.content)))
        body = self.adopted[-1][1]
        if path == "/discovery/adopt/bulk":
            results = [self._one_of_many(host) for host in body["devices"]]
            failed = sum(result["status"] == "failed" for result in results)
            counts = {"total": len(results), "succeeded": len(results) - failed, "failed": failed}
            return httpx.Response(200, json={**counts, "results": results})
        assert path == "/discovery/adopt"
        if body["ip_address"] in self.refused:
            return httpx.Response(409, json={"detail": "Printer has this address"})
        said = f"{body.get('device_id') or 'new'} it is"
        answer = {"device_id": "d9", "driver_id": "generic", "status": "online", "message": said}
        return httpx.Response(200, json=answer)

    def _one_of_many(self, host: dict) -> dict:
        ip, mac = host["ip_address"], host.get("mac_address", "").upper()
        if mac == CAMERA:
            why = "This host may be Front door at a new address"
            return {"ip_address": ip, "status": "failed", "error": why}
        return {"ip_address": ip, "status": "adopted", "driver_id": "generic"}


@pytest.fixture
def server(monkeypatch):
    server, real = _Server(), httpx.Client
    transport = httpx.MockTransport(server.handle)
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{**kw, "transport": transport}))
    return server


@pytest.fixture
def adopt(qt_app, server, monkeypatch):
    """Adopts the hosts, and answers the question with the button that has this text."""
    from PySide6.QtWidgets import QMessageBox

    from freesdn_agent.ui.dialogs.adopt import AdoptDialog

    dialogs = []

    def adopt(*hosts: dict, say: str | None = None):
        asked = []

        def answer(box) -> None:
            buttons = {button.text().replace("&", ""): button for button in box.buttons()}
            asked.append((box.text(), sorted(buttons)))
            buttons[say].click()

        monkeypatch.setattr(QMessageBox, "exec", answer)
        client = SyncFreeSDNClient("https://controller.example.com")
        dialog = AdoptDialog(list(hosts), [], "s1", "Lab", client)
        dialogs.append(dialog)
        dialog.asked, dialog.finished_with = asked, []
        dialog.adoption_finished.connect(dialog.finished_with.append)
        dialog.adopt_btn.click()
        return dialog

    yield adopt
    for dialog in dialogs:
        dialog.deleteLater()


def _shown(dialog) -> list[str]:
    """What the table says of each host."""
    items = [dialog.table.item(row, 3) for row in range(dialog.table.rowCount())]
    return [item.text() if item else "" for item in items]


FOUND = {"ip_address": THERE, "mac_address": CAMERA.lower(), "hostname": "cam"}


def test_the_user_says_that_the_host_is_the_device(adopt, server):
    dialog = adopt(FOUND, say=THIS)

    ((question, buttons),) = dialog.asked
    assert CAMERA in question and THERE in question and f"Front door ({HERE})" in question
    assert buttons == sorted([THIS, OTHER, "Cancel"])
    ((path, sent),) = server.adopted
    assert path == "/discovery/adopt"
    assert (sent["device_id"], sent["mac_address"]) == ("Front door", CAMERA)
    assert (sent["ip_address"], sent["site_id"]) == (THERE, "s1")
    assert "Front door it is" in _shown(dialog)[0]
    (result,) = dialog.finished_with
    assert (result["total"], result["succeeded"], result["failed"]) == (1, 1, 0)


def test_the_user_says_that_the_host_is_another_machine(adopt, server):
    dialog = adopt(FOUND, say=OTHER)

    ((path, sent),) = server.adopted
    assert path == "/discovery/adopt" and "device_id" not in sent
    assert "new it is" in _shown(dialog)[0]


def test_nothing_is_adopted_until_the_user_says_so(adopt, server):
    dialog = adopt(FOUND, say="Cancel")

    assert (server.adopted, dialog.finished_with) == ([], [])
    assert dialog.adopt_btn.isEnabled() and dialog.adopt_btn.text() == "Adopt"
    dialog.adopt_btn.click()
    assert len(dialog.asked) == 2, "the user can still decide"


def test_it_may_be_one_of_two_devices(adopt, server):
    """It was the front door, and has the address of the printer now."""
    server.host["known_as"] = {"ref_type": "device", "ref_id": "Printer"}

    dialog = adopt(FOUND, say="It is Printer")

    ((question, buttons),) = dialog.asked
    assert f"Front door ({HERE}) or Printer ({THERE})" in question
    assert buttons == sorted(["It is Front door", "It is Printer", OTHER, "Cancel"])
    assert server.adopted[0][1]["device_id"] == "Printer"


def test_a_host_without_a_mac_in_the_window_is_the_one_the_server_has(adopt, server):
    """A port scan names no MAC address, and without one the server takes no such answer."""
    adopt({"ip_address": THERE}, say=THIS)

    assert server.adopted[0][1]["mac_address"] == CAMERA


def test_the_host_is_adopted_where_the_server_saw_it_last(adopt, server):
    server.host["ip_address"] = "192.0.2.78"

    dialog = adopt(FOUND, say=THIS)

    assert server.adopted[0][1]["ip_address"] == "192.0.2.78"
    assert dialog.finished_with[0]["results"][0]["ip_address"] == THERE, "the window's list has it"


def _is_new(server):
    server.host["adopted_device_id"] = None


def _is_not_stored(server):
    server.host = {"id": "h2", "ip_address": HERE, "mac_address": "02:00:00:00:00:99"}


def _has_no_mac(server):
    server.host["mac_address"] = None


def _is_a_controller(server):
    server.host |= {
        "adopted_device_id": None,
        "known_as": {"ref_type": "controller", "ref_id": "Front door"},
    }


def _the_device(**has):
    def change(server):
        server.devices[0].update(has)

    return change


@pytest.mark.parametrize(
    "change",
    [
        _is_new,
        _is_not_stored,
        _has_no_mac,
        _is_a_controller,
        _the_device(id="gone"),
        _the_device(mac_address="02:00:00:00:00:99"),
        _the_device(controller_id="c1"),
        _the_device(external_id="voip_phone:1"),
    ],
)
def test_no_question_is_asked_that_can_have_one_answer_only(adopt, server, change):
    change(server)

    dialog = adopt({"ip_address": THERE} if change is _has_no_mac else FOUND)

    assert dialog.asked == []
    ((path, sent),) = server.adopted
    assert path == "/discovery/adopt" and "device_id" not in sent


def test_the_reason_of_a_refusal_is_shown(adopt, server):
    _is_new(server)
    server.refused.add(THERE)

    dialog = adopt(FOUND)

    assert _shown(dialog) == ["✗ Printer has this address"]
    assert dialog.finished_with[0]["failed"] == 1


def test_a_host_the_server_cannot_be_asked_about_is_not_adopted(adopt, server):
    """It would be a second device of one the user has."""
    server.hosts_answer = 503

    dialog = adopt(FOUND)

    assert server.adopted == []
    assert "503" in _shown(dialog)[0]


def test_several_hosts_are_sent_together_and_the_refused_one_says_why(adopt, server):
    """Two of them have one address: the reason of the one was shown for both."""
    laptop = {"ip_address": THERE, "mac_address": "02:00:00:00:00:99"}

    dialog = adopt(FOUND, laptop, {"ip_address": HERE})

    assert dialog.asked == []
    ((path, sent),) = server.adopted
    assert path == "/discovery/adopt/bulk" and len(sent["devices"]) == 3
    refused, *adopted = _shown(dialog)
    assert refused == "✗ This host may be Front door at a new address"
    assert adopted == ["✓ adopted (generic)"] * 2
