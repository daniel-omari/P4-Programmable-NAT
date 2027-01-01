#!/usr/bin/env python3
# Copyright 2019 Belma Turkovic
# TU Delft Embedded and Networked Systems Group.
# NOTICE: THIS FILE IS BASED ON https://github.com/p4lang/tutorials/tree/master/exercises/p4runtime, BUT WAS MODIFIED UNDER COMPLIANCE
# WITH THE APACHE 2.0 LICENCE FROM THE ORIGINAL WORK.
"""P4Runtime control plane for the NAT and PAT switches, with a small REST API."""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock, Thread

import grpc
from flask import Flask, jsonify, request
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from ports import NoFreePort, PortPool

ROOT = Path(__file__).resolve().parent
# The generated protobuf modules import each other as `p4...`, from inside util/lib.
sys.path[:0] = [str(ROOT), str(ROOT / "util" / "lib")]

from util.lib.p4_cli import bmv2, helper
from util.lib.p4_cli.convert import decode, encodeNum
from util.lib.p4_cli.switch import ShutdownAllSwitchConnections

log = logging.getLogger("controller")
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}


class SwitchController:
    """Connects to one switch, installs its P4 program and handles the packets it sends up."""

    def __init__(self, switch_id: str, address: str, device_id: int, p4info_helper, config: dict):
        self.switch_id = switch_id
        self.address = address
        self.device_id = device_id
        self.p4info_helper = p4info_helper
        self.config = config
        self.switch: bmv2.Bmv2SwitchConnection | None = None

    def connect(self, timeout: float = 60) -> None:
        """Wait for the switch to come up, then become its primary controller."""
        self.switch = bmv2.Bmv2SwitchConnection(self.switch_id, self.address, self.device_id)
        grpc.channel_ready_future(self.switch.channel).result(timeout=timeout)
        reply = self.switch.MasterArbitrationUpdate()
        if reply is None or reply.arbitration.status.code != 0:
            raise RuntimeError(f"{self.switch_id} already has another controller")

    def setup(self, bmv2_file_path: str) -> None:
        self.switch.SetForwardingPipelineConfig(
            p4info=self.p4info_helper.p4info, bmv2_json_file_path=bmv2_file_path)
        log.info("[%s] P4 program installed", self.switch_id)
        self.configure()

    def configure(self) -> None:
        """Install the entries the switch needs from the start. Subclasses fill this in."""

    def entry(self, table: str, match: dict, action: str | None = None, params: dict | None = None):
        return self.p4info_helper.buildTableEntry(
            table_name=f"MyIngress.{table}", match_fields=match,
            action_name=f"MyIngress.{action}" if action else None, action_params=params)

    def read_table(self, table: str) -> list[dict]:
        """Every entry in a table: its match fields, action parameters and packet counter."""
        name = f"MyIngress.{table}"
        info, entries = self.p4info_helper, []
        for response in self.switch.ReadTableEntries(info.get_tables_id(name), with_counters=True):
            for entity in response.entities:
                row = entity.table_entry
                if not row.match:
                    continue
                action = row.action.action
                action_name = info.get_actions_name(action.action_id)
                entries.append({
                    "match": {info.get_match_field_name(name, m.field_id): decode(
                        info.get_match_field_value(m), info.get_match_field_bitwidth(name, m.field_id))
                        for m in row.match},
                    "params": {info.get_action_param_name(action_name, p.param_id): decode(
                        p.value, info.get_action_param_bitwidth(action_name, p.param_id))
                        for p in action.params},
                    "packets": row.counter_data.packet_count,
                })
        return entries

    def run(self) -> None:
        """Handle packets until the connection closes. One bad packet doesn't stop the loop."""
        try:
            for message in self.switch.stream_msg_resp:
                if message.HasField("error"):
                    log.warning("[%s] switch reported: %s", self.switch_id, message.error.message)
                elif message.HasField("packet"):
                    try:
                        self.handle_packet(message.packet)
                    except Exception:
                        log.exception("[%s] could not handle a packet", self.switch_id)
        except grpc.RpcError as e:
            if e.code() != grpc.StatusCode.CANCELLED:
                log.error("[%s] connection lost: %s", self.switch_id, e.details())

    def handle_packet(self, packet) -> None:
        log.info("[%s] packet in: %s", self.switch_id, Ether(packet.payload).summary())


class NATController(SwitchController):
    """Static one-to-one NAT between the web servers and their external addresses (s2)."""

    def configure(self) -> None:
        for m in self.config["nat_mappings"]:
            internal, external = m["internal"], m["external"]
            self.switch.WriteTableEntry(self.entry(
                "t_nat_src", {"hdr.ipv4.srcAddr": internal}, "nat_rewrite_src", {"new_src": external}))
            self.switch.WriteTableEntry(self.entry(
                "t_nat_dst", {"hdr.ipv4.dstAddr": external}, "nat_rewrite_dst", {"new_dst": internal}))
            log.info("[%s] %s <-> %s", self.switch_id, internal, external)


@dataclass
class Flow:
    """One translated conversation. ICMP uses its echo identifier as the port."""

    proto: int
    internal_ip: str
    internal_port: int
    public_port: int
    remote_ip: str
    remote_port: int
    forwarded: bool = False  # opened from outside through a port-forwarding rule
    packets: int = 0
    last_seen: float = field(default_factory=time.monotonic)


class PATController(SwitchController):
    """Many-to-one NAT for the home network (s1).

    The first packet of a flow comes here. Once its two table entries are in, the switch
    translates everything after it alone.
    """

    HOME_PORT = 1
    INTERNET_PORT = 2

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.public_ip: str = self.config["public_ip"]
        self.home = ipaddress.ip_network(self.config["home_network"])
        self.idle = {p: float(self.config["idle_timeout_seconds"][n]) for p, n in PROTOCOLS.items()}
        self.pool = PortPool()
        self.flows: dict[tuple, Flow] = {}
        self.forwards: dict[int, tuple[str, int]] = {}  # external port -> internal host and port
        self.lock = RLock()  # the packet, expiry and API threads all change the state above

    def configure(self) -> None:
        Thread(target=self._expire_loop, daemon=True).start()

    # ------------------------------------------------ packets from the switch

    def handle_packet(self, packet) -> None:
        in_port = int.from_bytes(next(m.value for m in packet.metadata if m.metadata_id == 1), "big")
        pkt = Ether(packet.payload)
        if IP not in pkt:
            return
        proto, src, dst = pkt[IP].proto, pkt[IP].src, pkt[IP].dst
        if TCP in pkt or UDP in pkt:
            layer = pkt[TCP] if TCP in pkt else pkt[UDP]
            sport, dport = layer.sport, layer.dport
        elif ICMP in pkt and pkt[ICMP].type in (0, 8):
            sport, dport = pkt[ICMP].id, 0
            if in_port == self.INTERNET_PORT:
                sport, dport = dport, sport
        else:
            return

        with self.lock:
            if in_port == self.HOME_PORT:
                known = self._open_outbound(proto, src, sport, dst, dport)
            else:
                known = dst == self.public_ip and self._open_forwarded(proto, src, sport, dport)
        if known:
            # Send the packet back through the tables, so it's translated without a retransmission.
            self._packet_out(bytes(packet.payload), in_port, translate=True)
        elif TCP in pkt and in_port == self.INTERNET_PORT:
            self._refuse(pkt)

    def _open_outbound(self, proto, ip, port, remote_ip, remote_port) -> bool:
        if (proto, ip, port, remote_ip, remote_port) in self.flows:
            return True  # a second packet arrived before the entries were in
        if ipaddress.ip_address(ip) not in self.home and ip != self.public_ip:
            log.warning("[%s] dropped a packet with the spoofed source %s", self.switch_id, ip)
            return False
        try:
            public_port = self.pool.acquire(proto, ip, port)
        except NoFreePort as e:
            log.error("[%s] %s:%d refused, %s", self.switch_id, ip, port, e)
            return False
        try:
            self._install(Flow(proto, ip, port, public_port, remote_ip, remote_port))
        except grpc.RpcError:
            self.pool.release(proto, public_port)
            raise
        return True

    def _open_forwarded(self, proto, remote_ip, remote_port, external_port) -> bool:
        if proto == 1 or external_port not in self.forwards:
            return False
        ip, port = self.forwards[external_port]
        if (proto, ip, port, remote_ip, remote_port) not in self.flows:
            self._install(Flow(proto, ip, port, external_port, remote_ip, remote_port, forwarded=True))
        return True

    # ------------------------------------------------ table entries

    def _matches(self, f: Flow) -> tuple[dict, dict]:
        def match(src, dst, sport, dport):
            return {"hdr.ipv4.srcAddr": src, "hdr.ipv4.dstAddr": dst, "hdr.ipv4.protocol": f.proto,
                    "meta.srcPort": sport, "meta.dstPort": dport}

        return (match(f.internal_ip, f.remote_ip, f.internal_port, f.remote_port),
                match(f.remote_ip, self.public_ip, f.remote_port, f.public_port))

    def _install(self, f: Flow) -> None:
        outbound, inbound = self._matches(f)
        self.switch.WriteTableEntry(self.entry(
            "t_pat_in", inbound, "pat_rewrite_dst", {"new_dst": f.internal_ip, "new_port": f.internal_port}))
        try:
            self.switch.WriteTableEntry(self.entry(
                "t_pat_out", outbound, "pat_rewrite_src", {"new_src": self.public_ip, "new_port": f.public_port}))
        except grpc.RpcError:
            self.switch.DeleteTableEntry(self.entry("t_pat_in", inbound))
            raise
        self.flows[f.proto, f.internal_ip, f.internal_port, f.remote_ip, f.remote_port] = f
        log.info("[%s] %s %s:%d -> %s:%d as %s:%d", self.switch_id, PROTOCOLS[f.proto], f.internal_ip,
                 f.internal_port, f.remote_ip, f.remote_port, self.public_ip, f.public_port)

    def _remove(self, key: tuple) -> None:
        f = self.flows.pop(key)
        outbound, inbound = self._matches(f)
        self.switch.DeleteTableEntry(self.entry("t_pat_out", outbound))
        self.switch.DeleteTableEntry(self.entry("t_pat_in", inbound))
        if not f.forwarded:
            self.pool.release(f.proto, f.public_port)

    # ------------------------------------------------ expiry

    def _expire_loop(self) -> None:
        every = max(1.0, min(self.idle.values()) / 3)
        while True:
            time.sleep(every)
            try:
                self.expire()
            except grpc.RpcError as e:
                log.error("[%s] could not read the counters: %s", self.switch_id, e.details())
                if e.code() in (grpc.StatusCode.CANCELLED, grpc.StatusCode.UNAVAILABLE):
                    return

    def expire(self) -> None:
        """Remove flows whose packet counters haven't moved for their protocol's timeout."""
        with self.lock:
            self.refresh()
            now = time.monotonic()
            for key, f in list(self.flows.items()):
                if now - f.last_seen > self.idle[f.proto]:
                    self._remove(key)
                    log.info("[%s] expired %s %s:%d", self.switch_id, PROTOCOLS[f.proto],
                             f.internal_ip, f.internal_port)

    def refresh(self) -> None:
        """Update every flow's packet count from the switch's own counters."""
        counts: dict[tuple, int] = {}
        for e in self.read_table("t_pat_out"):
            m = e["match"]
            counts[m["hdr.ipv4.protocol"], m["hdr.ipv4.srcAddr"], m["meta.srcPort"],
                   m["hdr.ipv4.dstAddr"], m["meta.dstPort"]] = e["packets"]
        for e in self.read_table("t_pat_in"):
            m, p = e["match"], e["params"]
            key = (m["hdr.ipv4.protocol"], p["new_dst"], p["new_port"], m["hdr.ipv4.srcAddr"], m["meta.srcPort"])
            counts[key] = counts.get(key, 0) + e["packets"]
        for key, f in self.flows.items():
            if counts.get(key, 0) != f.packets:
                f.packets, f.last_seen = counts.get(key, 0), time.monotonic()

    # ------------------------------------------------ packets to the switch

    def _packet_out(self, payload: bytes, port: int, translate: bool) -> None:
        metadata = {1: encodeNum(port, 9), 2: encodeNum(int(translate), 1), 3: encodeNum(0, 6)}
        self.switch.PacketOut(self.p4info_helper.buildPacketOut(payload, metadata))

    def _refuse(self, pkt) -> None:
        """Answer an unwanted TCP connection with a reset, the way a closed port would (RFC 9293, 3.10.7.1)."""
        tcp = pkt[TCP]
        if tcp.flags.R:
            return  # never answer a reset with a reset
        if tcp.flags.A:
            reset = TCP(sport=tcp.dport, dport=tcp.sport, flags="R", seq=tcp.ack)
        else:
            length = pkt[IP].len - pkt[IP].ihl * 4 - tcp.dataofs * 4
            ack = (tcp.seq + length + int(tcp.flags.S) + int(tcp.flags.F)) % 2**32
            reset = TCP(sport=tcp.dport, dport=tcp.sport, flags="RA", seq=0, ack=ack)
        frame = Ether(src=pkt[Ether].dst, dst=pkt[Ether].src) / IP(src=pkt[IP].dst, dst=pkt[IP].src) / reset
        self._packet_out(bytes(frame), self.INTERNET_PORT, translate=False)
        log.info("[%s] refused %s:%d -> port %d", self.switch_id, pkt[IP].src, tcp.sport, tcp.dport)

    # ------------------------------------------------ used by the API

    def translations(self) -> list[dict]:
        with self.lock:
            self.refresh()
            now = time.monotonic()
            return [{
                "protocol": PROTOCOLS[f.proto],
                "internal": f"{f.internal_ip}:{f.internal_port}",
                "public": f"{self.public_ip}:{f.public_port}",
                "remote": f"{f.remote_ip}:{f.remote_port}",
                "forwarded": f.forwarded,
                "packets": f.packets,
                "idle_seconds": round(now - f.last_seen, 1),
            } for f in self.flows.values()]

    def add_forward(self, internal_ip: str, internal_port: int, external_port: int) -> None:
        """Raises ValueError if the rule makes no sense or the port is taken."""
        if ipaddress.ip_address(internal_ip) not in self.home:
            raise ValueError(f"internal_ip must be in {self.home}")
        with self.lock:
            if external_port in self.forwards or self.pool.in_use(external_port):
                raise ValueError(f"port {external_port} is already in use")
            self.forwards[external_port] = (internal_ip, internal_port)
            self.pool.reserved.add(external_port)

    def remove_forward(self, external_port: int) -> bool:
        """Delete a rule and close the connections that came in through it."""
        with self.lock:
            if self.forwards.pop(external_port, None) is None:
                return False
            self.pool.reserved.discard(external_port)
            for key in [k for k, f in self.flows.items() if f.forwarded and f.public_port == external_port]:
                self._remove(key)
            return True


# ---------------------------------------------------------------- REST API

def create_app(controllers: dict[str, SwitchController]) -> Flask:
    app = Flask(__name__)

    def pat() -> PATController:
        return next(c for c in controllers.values() if isinstance(c, PATController))

    @app.errorhandler(StopIteration)
    def no_pat_switch(_):
        return jsonify(error="the PAT switch is not connected"), 503

    @app.errorhandler(grpc.RpcError)
    def switch_error(_):
        return jsonify(error="the switch did not answer"), 502

    @app.get("/api/status")
    def status():
        return jsonify(status="running", switches_connected=len(controllers))

    @app.get("/api/switches")
    def switches():
        return jsonify([{"switch_id": c.switch_id, "address": c.address, "device_id": c.device_id}
                        for c in controllers.values()])

    @app.get("/api/nat")
    def translations():
        return jsonify(pat().translations())

    @app.get("/api/port-forwards")
    def list_forwards():
        return jsonify([{"external_port": e, "internal_ip": ip, "internal_port": p}
                        for e, (ip, p) in sorted(pat().forwards.items())])

    @app.post("/api/port-forwards")
    def add_forward():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify(error="send a JSON object"), 400
        ip, internal, external = (body.get(k) for k in ("internal_ip", "internal_port", "external_port"))
        if not isinstance(ip, str) or not all(type(p) is int and 0 < p < 65536 for p in (internal, external)):
            return jsonify(error="internal_ip must be a string, and both ports whole numbers from 1 to 65535"), 400
        try:
            pat().add_forward(ip, internal, external)
        except ValueError as e:
            return jsonify(error=str(e)), 409 if "in use" in str(e) else 400
        return jsonify(external_port=external, internal_ip=ip, internal_port=internal), 201

    @app.delete("/api/port-forwards/<int:external_port>")
    def remove_forward(external_port: int):
        if pat().remove_forward(external_port):
            return "", 204
        return jsonify(error="no such rule"), 404

    return app


# ---------------------------------------------------------------- start-up

TYPES = {"nat": NATController, "pat": PATController}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="controller.json", help="which switches to control")
    # Anyone who can reach the API can open ports into the home network, so it's local by default.
    parser.add_argument("--api-host", default=os.environ.get("API_HOST", "127.0.0.1"))
    parser.add_argument("--api-port", type=int, default=8080)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("werkzeug").setLevel(logging.WARNING)

    controllers: dict[str, SwitchController] = {}
    Thread(target=create_app(controllers).run, daemon=True,
           kwargs={"host": args.api_host, "port": args.api_port}).start()
    host = os.environ.get("SWITCH_HOST")  # set when the controller runs in its own container
    threads = []
    try:
        for cfg in json.loads(Path(args.config).read_text()):
            address = f"{host}:{cfg['address'].rpartition(':')[2]}" if host else cfg["address"]
            controller = TYPES[cfg["controller_type"]](
                cfg["switch_id"], address, cfg["device_id"], helper.P4InfoHelper(cfg["p4info"]),
                json.loads(Path(cfg["config_file"]).read_text()))
            controller.connect()
            controller.setup(cfg["p4file"])
            controllers[cfg["switch_id"]] = controller
            threads.append(Thread(target=controller.run, daemon=True))
            threads[-1].start()
        log.info("Ready. API on http://%s:%d", args.api_host, args.api_port)
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        pass
    finally:
        ShutdownAllSwitchConnections()


if __name__ == "__main__":
    main()
