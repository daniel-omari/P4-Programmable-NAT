"""Controller logic against a fake switch. The real network is tested by mininet/check.py."""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller as c
from ports import NoFreePort, PortPool

CONFIG = {"public_ip": "192.168.10.2", "home_network": "192.168.0.0/24",
          "idle_timeout_seconds": {"tcp": 300, "udp": 60, "icmp": 30}}


class FakeHelper:
    """Keeps entries as plain dictionaries instead of protobuf messages."""

    def buildTableEntry(self, **entry):
        return entry

    def buildPacketOut(self, payload, metadata):
        return payload, metadata


class FakeSwitch:
    def __init__(self):
        self.tables, self.sent = {}, []

    def _key(self, e):
        return e["table_name"], tuple(sorted(e["match_fields"].items()))

    def WriteTableEntry(self, e):
        assert self._key(e) not in self.tables, "the switch rejects duplicate entries"
        self.tables[self._key(e)] = e["action_params"]

    def DeleteTableEntry(self, e):
        del self.tables[self._key(e)]

    def PacketOut(self, packet):
        self.sent.append(packet)


@pytest.fixture
def pat():
    controller = c.PATController("s1", "", 1, FakeHelper(), CONFIG)
    controller.switch = FakeSwitch()
    controller.read_table = lambda _: []
    return controller


def arrive(pat, port, packet):
    raw = bytes(Ether() / packet)
    pat.handle_packet(SimpleNamespace(payload=raw, metadata=[SimpleNamespace(metadata_id=1, value=bytes([port]))]))


def outbound(ip, sport=5555, dst="10.10.0.32"):
    return IP(src=ip, dst=dst) / TCP(sport=sport, dport=80, flags="S")


def test_hosts_with_the_same_source_port_get_different_public_ports(pat):
    for ip in ("192.168.0.10", "192.168.0.12", "192.168.0.5"):
        arrive(pat, 1, outbound(ip))
    flows = list(pat.flows.values())
    assert flows[0].public_port == 5555  # the first host keeps its port
    assert len({f.public_port for f in flows}) == 3
    assert len(pat.switch.tables) == 6


def test_first_packet_is_sent_back_through_the_tables(pat):
    arrive(pat, 1, outbound("192.168.0.10"))
    (_, metadata), = pat.switch.sent
    assert metadata == {1: b"\x00\x01", 2: b"\x01", 3: b"\x00"}


def test_repeated_first_packet_installs_nothing_twice(pat):
    arrive(pat, 1, outbound("192.168.0.10"))
    arrive(pat, 1, outbound("192.168.0.10"))
    assert len(pat.switch.tables) == 2 and len(pat.switch.sent) == 2


def test_spoofed_source_is_dropped(pat):
    arrive(pat, 1, outbound("8.8.8.8"))
    assert not pat.switch.tables and not pat.switch.sent


def test_ping_identifiers_are_translated(pat):
    for ip in ("192.168.0.10", "192.168.0.12"):
        arrive(pat, 1, IP(src=ip, dst="10.10.0.32") / ICMP(type=8, id=7))
    assert len({f.public_port for f in pat.flows.values()}) == 2


def test_unsolicited_tcp_gets_a_valid_reset(pat):
    arrive(pat, 2, IP(src="10.10.0.32", dst="192.168.10.2") / TCP(sport=4000, dport=22, flags="S", seq=99))
    (raw, metadata), = pat.switch.sent
    reset = Ether(raw)
    assert metadata[1] == b"\x00\x02" and metadata[2] == b"\x00"
    assert (reset[IP].src, reset[IP].dst) == ("192.168.10.2", "10.10.0.32")
    assert reset[TCP].flags == "RA" and reset[TCP].ack == 100 and reset[TCP].sport == 22


def test_resets_and_udp_are_never_answered(pat):
    arrive(pat, 2, IP(src="10.10.0.32", dst="192.168.10.2") / TCP(dport=22, flags="R"))
    arrive(pat, 2, IP(src="10.10.0.32", dst="192.168.10.2") / UDP(dport=53))
    assert not pat.switch.sent


def test_port_forward_and_removal(pat):
    pat.add_forward("192.168.0.10", 80, 9090)
    arrive(pat, 2, IP(src="10.10.0.32", dst="192.168.10.2") / TCP(sport=4000, dport=9090, flags="S"))
    assert {"new_dst": "192.168.0.10", "new_port": 80} in pat.switch.tables.values()
    assert {"new_src": "192.168.10.2", "new_port": 9090} in pat.switch.tables.values()
    assert pat.remove_forward(9090)
    assert not pat.switch.tables and not pat.flows


def test_outbound_flow_never_takes_a_forwarded_port(pat):
    pat.add_forward("192.168.0.10", 80, 9090)
    arrive(pat, 1, outbound("192.168.0.12", sport=9090))
    assert next(iter(pat.flows.values())).public_port != 9090


def test_idle_flows_expire_and_free_their_port(pat):
    arrive(pat, 1, outbound("192.168.0.10"))
    flow = next(iter(pat.flows.values()))
    pat.expire()
    assert pat.flows
    flow.last_seen -= 301
    pat.expire()
    assert not pat.flows and not pat.switch.tables and not pat.pool.in_use(5555)


def test_pool_shares_a_port_between_servers_and_runs_out_cleanly():
    pool = PortPool(50000, 50001)
    assert pool.acquire(6, "a", 1) == pool.acquire(6, "a", 1) == 1
    assert sorted(pool.acquire(6, h, 1) for h in "bc") == [50000, 50001]
    with pytest.raises(NoFreePort):
        pool.acquire(6, "d", 1)
    pool.release(6, 1)
    assert pool.in_use(1)
    pool.release(6, 1)
    assert pool.acquire(6, "d", 1) == 1


@pytest.mark.parametrize("body, status", [
    ({"internal_ip": "192.168.0.10", "internal_port": 80, "external_port": 9090}, 201),
    ({"internal_ip": "192.168.0.10", "internal_port": 80, "external_port": 70000}, 400),
    ({"internal_ip": "192.168.0.10", "internal_port": True, "external_port": 9090}, 400),
    ({"internal_ip": "8.8.8.8", "internal_port": 80, "external_port": 9090}, 400),
    ({"internal_ip": "nonsense", "internal_port": 80, "external_port": 9090}, 400),
    ([], 400),
])
def test_api_validates_rules(pat, body, status):
    api = c.create_app({"s1": pat}).test_client()
    assert api.post("/api/port-forwards", json=body).status_code == status
    assert len(pat.forwards) == (status == 201)


def test_api_lifecycle(pat):
    api = c.create_app({"s1": pat}).test_client()
    rule = {"internal_ip": "192.168.0.10", "internal_port": 80, "external_port": 9090}
    assert api.post("/api/port-forwards", json=rule).status_code == 201
    assert api.post("/api/port-forwards", json=rule).status_code == 409
    assert api.get("/api/port-forwards").json == [rule]
    assert api.delete("/api/port-forwards/9090").status_code == 204
    assert api.delete("/api/port-forwards/9090").status_code == 404
    assert c.create_app({}).test_client().get("/api/nat").status_code == 503
