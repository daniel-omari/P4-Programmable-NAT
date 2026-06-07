#!/usr/bin/env python3
# Copyright 2019 Belma Turkovic
# TU Delft Embedded and Networked Systems Group.
# NOTICE: THIS FILE IS BASED ON https://github.com/p4lang/tutorials/tree/master/exercises/p4runtime, BUT WAS MODIFIED UNDER COMPLIANCE
# WITH THE APACHE 2.0 LICENCE FROM THE ORIGINAL WORK.

# Packet parsing and manipulation
from scapy.layers.l2 import Ether
from scapy.layers.inet import TCP, UDP, IP
# Flask web framework for REST API
from flask import Flask, jsonify
# Standard library imports
import sys
import argparse
import json
import os
from threading import Thread
import time
# Types
from typing import Any, List, Dict
# gRPC for P4Runtime communication
import grpc

# Add util directories to Python path to enable imports of P4Runtime libraries
# This allows us to import custom P4 helper modules from the util directory
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "util/"))
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "."))
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "util/lib/"))

# P4 Runtime utilities
import util.lib.p4_cli.helper as helper   # nopep8
from util.lib.p4_cli.switch import ShutdownAllSwitchConnections   # nopep8
import util.lib.p4_cli.bmv2 as bmv2   # nopep8
from util.lib.p4_cli.convert import encodeNum, decode   # nopep8
import util.lib.p4.config.v1.p4info_pb2   # nopep8


# Global state: stores active switch controllers indexed by switch_id
controllers = {}

# Global state: stores all controller threads for packet processing
threads = []


def printGrpcError(e):
    """
    Print detailed gRPC error information for debugging.

    Args:
        e: gRPC RpcError exception containing error details

    Outputs error message, status code, and traceback location to stdout.
    """
    print("gRPC Error:", e.details(), end="")
    status_code = e.code()
    print("(%s)" % status_code.name, end="")
    traceback = sys.exc_info()[2]
    print("[%s:%d]" % (traceback.tb_frame.f_code.co_filename, traceback.tb_lineno))


app = Flask(__name__)


# -------------------------------------------------------------------
# REST API: inspect PAT state and manage port-forwarding rules (read straight from the P4 tables).

@app.route('/api/nat/list', methods=['GET'])
def get_nat_list():
    """Return all active PAT translations from the P4 table."""
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404
    return jsonify(controllers['s1'].get_nat_translations())


@app.route('/api/port-forward/list', methods=['GET'])
def get_port_forward_list():
    """Return port-forwarding rules read from the P4 table."""
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404
    return jsonify(
        controllers['s1'].get_port_forward_rules_from_table()
    )


@app.route(
    '/api/port-forward/add/<internal_ip>/<int:internal_port>'
    '/<int:external_port>',
    methods=['GET']
)
def add_port_forward(internal_ip, internal_port, external_port):
    """Add a new port-forwarding rule at runtime."""
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404
    if controllers['s1'].add_port_forwarding_rule(
        internal_ip, internal_port, external_port
    ):
        return jsonify({
            'status': 'Rule added',
            'rule': f"{external_port} -> "
                    f"{internal_ip}:{internal_port}"
        })
    else:
        return jsonify({'error': 'Failed to add rule'}), 500

# -------------------------------------------------------------------


@app.route('/api/status', methods=['GET'])
def get_status():
    """Simple health endpoint to verify controller/API are running."""
    return jsonify({
        'status': 'Controller is running',
        'switches_connected': len(controllers)
    })


@app.route('/api/switches', methods=['GET'])
def get_switches():
    """
    Returns information about all connected switches.

    Returns:
        JSON array containing switch information (switch_id, address, device_id).
    """
    global controllers
    resp = []

    for switch_id, controller in controllers.items():
        resp.append({
            'switch_id': switch_id,
            'address': controller.address,
            'device_id': controller.device_id
        })

    if len(resp) == 0:
        return jsonify([]), 203

    return jsonify(resp)


def run_http_server(port=8080):
    """
    Run the Flask HTTP server in a separate thread.
    """
    app.run(host='0.0.0.0', port=port, debug=False, use_reloader=False)


class SwitchController:
    """
    Base class for switch controller with packet learning logic.

    This class manages the connection to a P4 programmable switch via P4Runtime,
    handles switch configuration, and processes incoming packets.
    """

    def __init__(self, switch_id: str, address: str, device_id: int, p4info_helper, config: dict):
        """
        Initialize the switch controller.

        Args:
            switch_id: Unique identifier for the switch (e.g., 's1', 's2')
            address: gRPC server address for P4Runtime (e.g., '127.0.0.1:50001')
            device_id: Numeric device identifier for the switch
            p4info_helper: Helper object for P4Info file parsing
            config: Configuration dictionary loaded from JSON
        """
        self.switch_id = switch_id
        self.address = address
        self.device_id = device_id
        self.p4info_helper = p4info_helper
        self.config = config
        # Will hold the P4Runtime connection object
        self.switch: bmv2.Bmv2SwitchConnection | None = None
        self.smac: List[str] = []  # Source MAC address learning table

    def connect(self):
        """Establish connection to the switch."""
        self.switch = bmv2.Bmv2SwitchConnection(
            name=self.switch_id,
            address=self.address,
            device_id=self.device_id,
            proto_dump_file=f"{self.switch_id}-p4runtime.log",
        )
        return self.switch

    def read_table(self, table_name: str):
        """
        This method reads all entries from a specified table on the switch and decodes them into a human-readable format.

        Args:
            table_name: Name of the table to read entries from
        Returns:
            A list of dictionaries, each representing a table entry with fields:
            - is_default: Boolean indicating if this is the default entry
            - priority: Priority of the entry (if applicable)
            - matches: Dictionary of match field names and their decoded values
            - action: Dictionary containing action name and parameters (if applicable)
        """
        table_id = self.p4info_helper.get_tables_id(table_name)
        entries = []
        for response in self.switch.ReadTableEntries(table_id=table_id):
            for entity in response.entities:
                te = entity.table_entry
                entry = {
                    "is_default": te.is_default_action,
                    "priority": te.priority if te.priority else None,
                    "matches": {},
                    "action": None,
                }

                # matches
                for mf in te.match:
                    # get human name for the match field
                    try:
                        mname = self.p4info_helper.get_match_field_name(
                            table_name, mf.field_id)
                    except Exception:
                        mname = f"field_id_{mf.field_id}"
                    # decode value via the helper
                    mval = self.p4info_helper.get_match_field_value(mf)
                    bitwidth = self.p4info_helper.get_match_field_bitwidth(
                        table_name, mf.field_id)

                    # Handle ternary match fields which return
                    # tuples (value, mask) instead of plain bytes
                    try:
                        if isinstance(mval, tuple) and len(mval) == 2:
                            decoded_value = decode(mval[0], bitwidth)
                            decoded_mask = decode(mval[1], bitwidth)
                            entry["matches"][mname] = (
                                decoded_value, decoded_mask
                            )
                        else:
                            entry["matches"][mname] = decode(
                                mval, bitwidth)
                    except (AttributeError, TypeError):
                        entry["matches"][mname] = mval

                # action + params
                if te.action and te.action.action.action_id != 0:
                    aid = te.action.action.action_id
                    aname = self.p4info_helper.get_actions_name(aid)
                    params = {}
                    for p in te.action.action.params:
                        try:
                            pname = self.p4info_helper.get_action_param_name(
                                aname, p.param_id)
                        except Exception:
                            pname = f"param_{p.param_id}"
                        params[pname] = decode(p.value, self.p4info_helper.get_action_param_bitwidth(
                            aname, p.param_id))  # raw bytes; decode as needed
                    entry["action"] = {"name": aname, "params": params}

                entries.append(entry)
        return entries

    def configure(self):
        """
        Configure the switch with initial table entries and runtime settings.

        This method can be overridden by subclasses to install initial table entries,
        create multicast groups, or perform other switch-specific configuration.
        By default, no configuration is performed.
        """
        return

    def setup(self, bmv2_file_path: str):
        """
        Set up the switch with P4 program and configuration.

        Args:
            bmv2_file_path: Path to the compiled P4 program (BMv2 JSON file)

        Raises:
            grpc.RpcError: If connection fails or election ID is already in use
        """
        # Establish gRPC connection and set master arbitration update
        # This ensures this controller has primary control of the switch
        try:
            MasterArbitrationUpdate = self.switch.MasterArbitrationUpdate()
            print(
                f"[{self.switch_id}] MasterArbitrationUpdate: {MasterArbitrationUpdate}")
            if MasterArbitrationUpdate is None:
                print(f"[{self.switch_id}] Failed to establish the connection")
        except grpc.RpcError as e:
            # Handle the case where another controller is already connected
            if "already used" in str(e):
                print(
                    f"[{self.switch_id}] Error: Election ID already in use by another controller")
                print(
                    "Try: 1) Wait and retry  2) Restart the switch  3) Kill competing processes")
                raise
            else:
                raise

        # Install the P4 program on the switch
        # This loads the compiled P4 program and P4Info metadata onto the switch
        try:
            self.switch.SetForwardingPipelineConfig(
                p4info=self.p4info_helper.p4info, bmv2_json_file_path=bmv2_file_path
            )
            print(
                f"[{self.switch_id}] Installed P4 Program using SetForwardingPipelineConfig")
        except Exception as e:
            print(f"[{self.switch_id}] Forwarding Pipeline added.")
            print(e)

    def run(self):
        """
        Main packet processing loop - continuously listens for packets from the switch.

        This method runs indefinitely, receiving PacketIn messages from the switch
        via the P4Runtime stream channel and processing them. Can be overridden
        by subclasses to implement custom packet handling logic.
        """
        print(f"[{self.switch_id}] Starting packet processing loop...")
        while True:
            try:
                print(f"[{self.switch_id}] Listening for packets...")
                # Block and wait for a PacketIn message from the switch
                msg = self.switch.PacketIn()
                print(f"[{self.switch_id}] Got stream message")

                # No message received - sleep briefly and continue waiting
                if msg is None:
                    time.sleep(0.1)
                    continue

                # If the stream contains an error, print detailed error information
                # This helps diagnose issues with PacketOut, digest acknowledgments, etc.
                try:
                    if msg.HasField("error"):
                        err = msg.error
                        print(
                            f"[{self.switch_id}] StreamError received: canonical_code={err.canonical_code} code={err.code} space='{err.space}' message='{err.message}'")
                        # Print any specific error details present
                        try:
                            if err.HasField('packet_out'):
                                print(
                                    f"[{self.switch_id}] PacketOutError: {err.packet_out}")
                            elif err.HasField('digest_list_ack'):
                                print(
                                    f"[{self.switch_id}] DigestListAckError: {err.digest_list_ack}")
                            elif err.HasField('other'):
                                print(
                                    f"[{self.switch_id}] StreamOtherError: {err.other}")
                        except Exception:
                            # Safe fallback if detail fields are not present or accessible
                            pass
                        continue
                except Exception:
                    # If HasField isn't available for some message types, fall back
                    pass

                # Normal packet-in handling - process packets sent to controller
                try:
                    if msg.HasField("packet"):
                        self.handle_packet(msg)
                    else:
                        print(
                            f"[{self.switch_id}] Unhandled stream message: {msg}")
                except Exception:
                    # If message doesn't support HasField or structure differs, try to handle directly
                    self.handle_packet(msg)

            except grpc.RpcError as e:
                printGrpcError(e)
                break
            except Exception as e:
                print(f"[{self.switch_id}] Exception in run loop: {e}")
                break

    def handle_packet(self, packetin):
        """
        Handle incoming packet from the switch.

        Args:
            packetin: P4Runtime PacketIn message containing packet data and metadata

        This method can be overridden by subclasses to implement custom packet
        processing logic. By default, it simply logs the packet details.
        """
        print(f"[{self.switch_id}] PACKET IN received: {str(packetin)}")
        # Extract the raw packet payload
        data = packetin.packet.payload
        # Parse the Ethernet frame using Scapy
        a = Ether(bytes(data))
        print(f"[{self.switch_id}] Received packet: {a.summary()}")


class NATController(SwitchController):
    """
    Controller for NAT (Network Address Translation) switch (s2).

    Manages static 1-to-1 NAT, translating IP addresses between
    the web subnet (10.0.0.0/16) and the external subnet (10.20.0.0/16).
    """

    def configure(self):
        """
        Install NAT-specific configuration and table entries.

        Loads NAT translation rules from the configuration file and installs
        them into the switch's forwarding tables.
        """
        print(f"[{self.switch_id}] Installing NAT configuration...")
        print(self.config)

        # Static 1-to-1 NAT mappings (internal host <-> external address).
        nat_mappings = [
            {"internal": "10.0.0.2", "external": "10.20.0.2"},
            {"internal": "10.0.0.3", "external": "10.20.0.3"},
        ]

        for m in nat_mappings:
            internal_ip = m["internal"]
            external_ip = m["external"]
            print(
                f"[{self.switch_id}] Adding Rule: "
                f"{internal_ip} <-> {external_ip}"
            )

            # Rewrite src from internal to external (outgoing)
            self.switch.WriteTableEntry(
                self.p4info_helper.buildTableEntry(
                    table_name="MyIngress.t_nat_src",
                    match_fields={
                        "hdr.ipv4.srcAddr": internal_ip
                    },
                    action_name="MyIngress.nat_rewrite_src",
                    action_params={"new_src": external_ip}
                )
            )

            # Rewrite dst from external to internal (incoming)
            self.switch.WriteTableEntry(
                self.p4info_helper.buildTableEntry(
                    table_name="MyIngress.t_nat_dst",
                    match_fields={
                        "hdr.ipv4.dstAddr": external_ip
                    },
                    action_name="MyIngress.nat_rewrite_dst",
                    action_params={"new_dst": internal_ip}
                )
            )

        # Verify tables are populated
        entries = self.read_table("MyIngress.t_nat_dst")
        if entries:
            print(f"[{self.switch_id}] Table populated!")
        else:
            print(f"[{self.switch_id}] ERROR! Table still empty!")
        return super().configure()


class PATController(SwitchController):
    """
    Controller for PAT (Port Address Translation) switch.

    This controller manages a switch performing port-based NAT (PAT),
    translating both IP addresses and port numbers for outbound connections.
    """

    # Public IP of the WAN-facing interface (wan1 subnet)
    PUBLIC_IP = "192.168.10.2"
    INTERNAL_PORT = 1
    EXTERNAL_PORT = 2

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # In-memory list of configured port-forwarding rules.
        self.port_forwarding_rules: List[Dict] = []

    # -----------------------------------------------------------
    # API helper methods

    # Return active PAT translations from t_pat_out table. (reads directly from the P4 switch)
    def get_nat_translations(self) -> List[Dict]:
        translations = []
        try:
            entries = self.read_table("MyIngress.t_pat_out")
            for e in entries:
                if 'matches' in e:
                    translations.append(e['matches'])
        except Exception as e:
            print(f"Error reading tables: {e}")
        return translations

    # Read port forwarding rules from P4 tables, extract relevant match fields and action parameters
    def get_port_forward_rules_from_table(self) -> List[Dict]:
        rules = []
        try:
            entries = self.read_table("MyIngress.t_pat_in")
            for e in entries:
                if ('action' in e and e['action']
                        and e['action'].get('name')
                        == 'MyIngress.pat_rewrite_dst_port'):
                    matches = e.get('matches', {})
                    params = e['action'].get('params', {})

                    # Extracts external port from the dst port match
                    tcp_dst = matches.get('hdr.tcp.dstPort', 0)
                    if isinstance(tcp_dst, (list, tuple)):
                        external_port = tcp_dst[0]
                    else:
                        external_port = tcp_dst

                    rules.append({
                        "internal_ip": params.get(
                            'new_dst', 'unknown'),
                        "internal_port": int(
                            params.get('new_port', 0)),
                        "external_port": int(external_port)
                        if external_port else 0
                    })
        except Exception as e:
            print(
                f"Error reading port forwarding rules: {e}")
            import traceback
            traceback.print_exc()
        return rules

    # Registers a new port forwarding rule (stored in memory and will be applied reactively when a matching incoming packet arrives)
    def add_port_forwarding_rule(
        self, internal_ip: str, internal_port: int,
        external_port: int
    ) -> bool:
        try:
            print(
                f"[{self.switch_id}] Adding Port Forward: "
                f"Public:{external_port} -> "
                f"{internal_ip}:{internal_port}"
            )
            self.port_forwarding_rules.append({
                "internal_ip": internal_ip,
                "internal_port": int(internal_port),
                "external_port": int(external_port)
            })
            return True
        except Exception as e:
            print(f"Error adding forwarding rule: {e}")
            return False

    # -----------------------------------------------------------
    # TCP RST generation

    # Sends a TCP RST back to the external host.
    # This function is called when an incoming TCP connection has no matching port-forwarding rule or established communication.
    def send_tcp_rst(self, pkt):
        try:
            if IP not in pkt or TCP not in pkt:
                return

            ip_layer = pkt[IP]
            tcp_layer = pkt[TCP]

            # Builds RST with swapped src/dst
            rst_pkt = (
                Ether(
                    src=str(pkt[Ether].dst),
                    dst=str(pkt[Ether].src)
                )
                / IP(
                    src=str(ip_layer.dst),
                    dst=str(ip_layer.src)
                )
                / TCP(
                    sport=int(tcp_layer.dport),
                    dport=int(tcp_layer.sport),
                    flags="RA",
                    seq=0,
                    ack=int(tcp_layer.seq) + 1
                )
            )

            packet_out = self.p4info_helper.buildPacketOut(
                payload=bytes(rst_pkt), metadata={}
            )
            self.switch.PacketOut(packet_out)
            print(
                f"[{self.switch_id}] Sent TCP RST to "
                f"{ip_layer.src}"
            )
        except Exception as e:
            print(f"Error sending RST: {e}")
            import traceback
            traceback.print_exc()

    # -----------------------------------------------------------
    # Reactive packet handling

    # Outgoing traffic: install per-flow rules in t_pat_out and t_pat_in to translate src IP to public IP and reverse for return traffic
    # Incoming traffic: check port forwarding rules, if match install the rules, otherwise send TCP RST.
    def handle_packet(self, packetin):
        """
        Reactively handle a packet punted to the controller.

        Outbound packets (from the private 192.168.0.0/24 network) get a pair of
        per-flow translation rules installed in t_pat_out and t_pat_in. Inbound
        packets are matched against the configured port-forwarding rules; if none
        match, the connection is refused with a TCP RST.

        Args:
            packetin: P4Runtime PacketIn message containing the packet and metadata
        """
        try:
            data = packetin.packet.payload
            pkt = Ether(data)

            if IP not in pkt:
                return

            ip_layer = pkt[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            protocol = int(ip_layer.proto)

            src_port = 0
            dst_port = 0
            if TCP in pkt:
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
            elif UDP in pkt:
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)

            if ip_layer.src.startswith("192.168.0."):
                print(
                    f"[{self.switch_id}] Outbound: "
                    f"{src_ip}:{src_port} -> "
                    f"{dst_ip}:{dst_port}"
                )

                # Install outbound rule in t_pat_out:
                # rewrite src IP to public IP
                try:
                    out_match = {
                        "hdr.ipv4.srcAddr": src_ip,
                        "hdr.ipv4.dstAddr": dst_ip,
                        "hdr.ipv4.protocol": protocol,
                    }
                    # Only add port fields for TCP/UDP
                    # rejects ternary fields with zero mask
                    if protocol == 6:
                        out_match["hdr.tcp.srcPort"] = (
                            src_port, 65535)
                        out_match["hdr.tcp.dstPort"] = (
                            dst_port, 65535)
                    elif protocol == 17:
                        out_match["hdr.udp.srcPort"] = (
                            src_port, 65535)
                        out_match["hdr.udp.dstPort"] = (
                            dst_port, 65535)

                    self.switch.WriteTableEntry(
                        self.p4info_helper.buildTableEntry(
                            table_name="MyIngress.t_pat_out",
                            match_fields=out_match,
                            action_name=(
                                "MyIngress.pat_rewrite_src"),
                            action_params={
                                "new_src": self.PUBLIC_IP},
                            priority=100
                        )
                    )
                except Exception:
                    pass

                # Install inbound rule in t_pat_in:
                # rewrite dst IP back to the home host
                try:
                    in_match = {
                        "hdr.ipv4.srcAddr": dst_ip,
                        "hdr.ipv4.dstAddr": str(
                            self.PUBLIC_IP),
                        "hdr.ipv4.protocol": protocol,
                    }
                    if protocol == 6:
                        in_match["hdr.tcp.srcPort"] = (
                            dst_port, 65535)
                        in_match["hdr.tcp.dstPort"] = (
                            src_port, 65535)
                    elif protocol == 17:
                        in_match["hdr.udp.srcPort"] = (
                            dst_port, 65535)
                        in_match["hdr.udp.dstPort"] = (
                            src_port, 65535)

                    self.switch.WriteTableEntry(
                        self.p4info_helper.buildTableEntry(
                            table_name="MyIngress.t_pat_in",
                            match_fields=in_match,
                            action_name=(
                                "MyIngress.pat_rewrite_dst"),
                            action_params={
                                "new_dst": src_ip},
                            priority=200
                        )
                    )
                except Exception:
                    pass

            else:
                # No outbound match: check the configured port-forwarding rules.
                forwarding_rule = None
                for rule in self.port_forwarding_rules:
                    if (rule["external_port"] == dst_port
                            and dst_ip == self.PUBLIC_IP):
                        forwarding_rule = rule
                        break

                if forwarding_rule:
                    int_ip = str(
                        forwarding_rule['internal_ip'])
                    int_port = int(
                        forwarding_rule['internal_port'])
                    ext_port = int(
                        forwarding_rule['external_port'])

                    print(
                        f"[{self.switch_id}] Port Forward "
                        f"Hit! Installing flow for "
                        f"{src_ip} -> {int_ip}"
                    )

                    # Rule 1 (inbound): rewrite dst IP+port to internal host:port
                    try:
                        pf_in = {
                            "hdr.ipv4.srcAddr": src_ip,
                            "hdr.ipv4.dstAddr": str(
                                self.PUBLIC_IP),
                            "hdr.ipv4.protocol": protocol,
                        }
                        if protocol == 6:
                            pf_in["hdr.tcp.srcPort"] = (
                                src_port, 65535)
                            pf_in["hdr.tcp.dstPort"] = (
                                dst_port, 65535)
                        elif protocol == 17:
                            pf_in["hdr.udp.srcPort"] = (
                                src_port, 65535)
                            pf_in["hdr.udp.dstPort"] = (
                                dst_port, 65535)

                        self.switch.WriteTableEntry(
                            self.p4info_helper.buildTableEntry(
                                table_name=(
                                    "MyIngress.t_pat_in"),
                                action_name=(
                                    "MyIngress"
                                    ".pat_rewrite_dst_port"),
                                match_fields=pf_in,
                                action_params={
                                    "new_dst": int_ip,
                                    "new_port": int_port
                                },
                                priority=200
                            )
                        )
                    except Exception as e:
                        print(
                            f"[{self.switch_id}] "
                            f"PF Install Error: {e}"
                        )

                    # Rule 2 (outbound): rewrite src IP+port back to public IP + external port
                    try:
                        pf_out = {
                            "hdr.ipv4.srcAddr": int_ip,
                            "hdr.ipv4.dstAddr": src_ip,
                            "hdr.ipv4.protocol": protocol,
                        }
                        if protocol == 6:
                            pf_out["hdr.tcp.srcPort"] = (
                                int_port, 65535)
                            pf_out["hdr.tcp.dstPort"] = (
                                src_port, 65535)
                        elif protocol == 17:
                            pf_out["hdr.udp.srcPort"] = (
                                int_port, 65535)
                            pf_out["hdr.udp.dstPort"] = (
                                src_port, 65535)

                        self.switch.WriteTableEntry(
                            self.p4info_helper.buildTableEntry(
                                table_name=(
                                    "MyIngress.t_pat_out"),
                                action_name=(
                                    "MyIngress"
                                    ".pat_rewrite_src_port"),
                                match_fields=pf_out,
                                action_params={
                                    "new_src": self.PUBLIC_IP,
                                    "new_port": ext_port
                                },
                                priority=100
                            )
                        )
                    except Exception:
                        pass

                    print(
                        f"[{self.switch_id}] PF Rules "
                        f"Installed. Waiting for Retry."
                    )

                # If no rule matched, send TCP RST
                elif TCP in pkt:
                    print(
                        f"[{self.switch_id}] Connection "
                        f"refused: {src_ip}:{src_port} -> "
                        f"{dst_ip}:{dst_port}"
                        f" - sending TCP RST"
                    )
                    self.send_tcp_rst(pkt)

        except Exception as e:
            print(f"[{self.switch_id}] Packet Error: {e}")
            import traceback
            traceback.print_exc()


def main(switches_config: List[Dict[str, Any]] | None = None):
    """
    Main controller function that supports multiple switches.

    Args:
        switches_config: List of switch configurations, each containing:
            - switch_id: Identifier for the switch (e.g., 's1', 's2')
            - address: gRPC address (e.g., '127.0.0.1:50001')
            - device_id: Device ID for the switch
            - config_file: Path to runtime config JSON file
            - controller_type: which controller to use for the switch ('nat' or 'pat')
    """
    global controllers, threads

    # Default to single switch if no config provided (backward compatibility)
    if switches_config is None or len(switches_config) == 0:
        print("No switch configuration provided, exiting.")
        sys.exit(1)

    # Start HTTP server in a separate thread
    http_thread = Thread(target=run_http_server, args=(8080,), daemon=True)
    http_thread.start()
    print("HTTP server started on http://0.0.0.0:8080")

    try:
        # Create and setup controllers for each switch in the configuration
        # Each switch gets its own controller instance and packet processing thread
        for switch_cfg in switches_config:
            switch_id = switch_cfg['switch_id']
            config_file_path = switch_cfg['config_file']
            bmv2_file_path = switch_cfg['p4file']

            if not os.path.exists(config_file_path):
                print(
                    f"Runtime config file {config_file_path} not found for {switch_id}!")
                continue

            # Load runtime configuration (e.g., table entries, translation rules)
            config = json.load(open(config_file_path))

            # Validate that required P4 files exist before proceeding
            if not os.path.exists(switch_cfg['p4info']):
                print(
                    f"P4Info file {switch_cfg['p4info']} not found for {switch_id}!")
                continue

            if not os.path.exists(switch_cfg['p4file']):
                print(
                    f"BMv2 JSON file {switch_cfg['p4file']} not found for {switch_id}!")
                continue

            # Create controller instance using the appropriate class based on switch type
            # This allows different switches to have specialized packet handling logic
            if switch_cfg.get('controller_type', "") == 'pat':
                controller_class = PATController
            elif switch_cfg.get('controller_type', "") == 'nat':
                controller_class = NATController
            else:
                controller_class = SwitchController

            # Instantiate the controller with all necessary configuration
            controller = controller_class(
                switch_id=switch_id,
                address=switch_cfg['address'],
                device_id=switch_cfg['device_id'],
                p4info_helper=helper.P4InfoHelper(switch_cfg['p4info']),
                config=config
            )

            # Establish connection, load P4 program, and apply initial configuration
            controller.connect()
            controller.setup(bmv2_file_path)
            controller.configure()

            # Store controller in global registry for API access
            controllers[switch_id] = controller

            # Create a daemon thread for this switch's packet processing loop
            # Daemon threads will automatically terminate when the main program exits
            thread = Thread(target=controller.run, daemon=True)
            thread.start()
            threads.append(thread)
            print(f"[{switch_id}] Controller thread started")

        # Wait for all threads (they run indefinitely until interrupted)
        # This keeps the main thread alive while controllers process packets
        for thread in threads:
            thread.join()

    except KeyboardInterrupt:
        print(" Shutting down.")
    except grpc.RpcError as e:
        printGrpcError(e)
    finally:
        # Ensure all switch connections are properly closed on exit
        ShutdownAllSwitchConnections()


if __name__ == "__main__":
    # Parse command-line arguments
    parser = argparse.ArgumentParser(description="P4Runtime NAT/PAT controller")
    parser.add_argument(
        "--config",
        help="Path to controller configuration JSON file (default: controller.json)",
        type=str,
        action="store",
        required=False,
        default="controller.json",
    )

    args = parser.parse_args()

    # Load switch configuration from JSON file
    # This file defines which switches to connect to and their parameters
    switches_config = json.load(open(args.config))

    # Start the main controller with the loaded configuration
    main(switches_config=switches_config)
