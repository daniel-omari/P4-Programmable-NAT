#!/usr/bin/env python3
# Copyright 2019 Belma Turkovic
# TU Delft Embedded and Networked Systems Group.
# NOTICE: THIS FILE IS BASED ON https://github.com/p4lang/tutorials/tree/master/exercises/p4runtime, BUT WAS MODIFIED UNDER COMPLIANCE
# WITH THE APACHE 2.0 LICENCE FROM THE ORIGINAL WORK.

# Packet parsing and manipulation
from scapy.all import (
    Ether,
    IP,
    TCP,
    UDP,
)

# Flask web framework for REST API
from flask import Flask, jsonify

# Standard library imports
import time
from threading import Thread
import os
import json
import argparse
import sys
from logging import log

# gRPC for P4Runtime communication
import grpc

# P4 Runtime utilities
import util.lib.p4_cli.helper as helper
from util.lib.p4_cli.switch import ShutdownAllSwitchConnections
import util.lib.p4_cli.bmv2 as bmv2
from util.lib.p4_cli.convert import encodeNum, decode
# Add util directories to Python path to enable imports of P4Runtime libraries
# This allows us to import custom P4 helper modules from the util directory
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "util/"))
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "."))
sys.path.append(os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "util/lib/"))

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

# Task 3 API Endpoints


@app.route('/api/nat/list', methods=['GET'])
def get_nat_list():
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404
    return jsonify(controllers['s1'].get_nat_translations())


@app.route('/api/port-forward/list', methods=['GET'])
def get_port_forward_list():
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404
    return jsonify(controllers['s1'].port_forwarding_rules)


@app.route('/api/port-forward/add/<internal_ip>/<int:internal_port>/<int:external_port>', methods=['GET'])
def add_port_forward(internal_ip, internal_port, external_port):
    global controllers
    if 's1' not in controllers:
        return jsonify({'error': 's1 not connected'}), 404

    if controllers['s1'].add_port_forwarding_rule(internal_ip, internal_port, external_port):
        return jsonify({'status': 'Rule added', 'rule': f"{external_port} -> {internal_ip}:{internal_port}"})
    else:
        return jsonify({'error': 'Failed to add rule'}), 500

# ------------------------------------------------------------ #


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
        JSON array containing switch information (switch_id, address, device_id)
        or 404 error if no switches are connected.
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
        return jsonify({
            'error': f'Switch {switch_id} not found'
        }), 404

    return jsonify(resp)


def run_http_server(port=5000):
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

    def __init__(self, switch_id, address, device_id, p4info_helper, config):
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
        self.switch = None  # Will hold the BMv2 switch connection
        self.smac = []  # Source MAC address learning table

    def connect(self):
        """Establish connection to the switch."""
        self.switch = bmv2.Bmv2SwitchConnection(
            name=self.switch_id,
            address=self.address,
            device_id=self.device_id,
            proto_dump_file=f"{self.switch_id}-p4runtime.log",
        )
        return self.switch

    def read_table(self, table_name):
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
                    entry["matches"][mname] = decode(
                        mval, self.p4info_helper.get_match_field_bitwidth(table_name, mf.field_id))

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

    def setup(self, bmv2_file_path):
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
    Controller for NAT (Network Address Translation) switch.

    This controller manages a switch performing basic NAT functionality,
    translating IP addresses for packets traversing the network boundary.
    """

    def configure(self):
        """
        Install NAT-specific configuration and table entries.

        Loads NAT translation rules from the configuration file and installs
        them into the switch's forwarding tables.
        """
        print(f"[{self.switch_id}] Installing NAT configuration...")
        print(self.config)

        # TODO: Add logic to install NAT table entries from config

        # Map internal Web IPs to the external IPs
        nat_mappings = [
            # 10.0.0.2 internally = 10.20.0.2 externally
            {"internal": "10.0.0.2", "external": "10.20.0.2"},
            {"internal": "10.0.0.3", "external": "10.20.0.3"}  # same logic
        ]

        for map_entry in nat_mappings:
            internal_ip = map_entry["internal"]
            external_ip = map_entry["external"]

            print(f"[{self.switch_id}] Adding Rule: {internal_ip} <-> {external_ip}")

            # Outbound rule: Rewrite source IP
            self.switch.WriteTableEntry(
                self.p4info_helper.buildTableEntry(
                    table_name="MyIngress.t_nat_src",
                    match_fields={"hdr.ipv4.srcAddr": internal_ip},
                    action_name="MyIngress.nat_rewrite_src",
                    action_params={"new_src": external_ip}
                )
            )

            # Inbound rule: Rewrite destination IP
            self.switch.WriteTableEntry(
                self.p4info_helper.buildTableEntry(
                    table_name="MyIngress.t_nat_dst",
                    match_fields={"hdr.ipv4.dstAddr": external_ip},
                    action_name="MyIngress.nat_rewrite_dst",
                    action_params={"new_dst": internal_ip}
                )
            )

        # DEBUG: Verify
        print(f"[{self.switch_id}] Verifying table entries...")
        entries = self.read_table("MyIngress.t_nat_dst")
        if entries:
            print(f"[{self.switch_id}] SUCCESS: Table populated!")
        else:
            print(
                f"[{self.switch_id}] ERROR: Table still empty (Device ID mismatch?)")

        return super().configure()


class PATController(SwitchController):
    """
    Controller for PAT (Port Address Translation) switch.

    This controller manages a switch performing port-based NAT (PAT),
    translating both IP addresses and port numbers for outbound connections.
    """

    PUBLIC_IP = "192.168.10.2"
    INTERNAL_PORT = 1
    EXTERNAL_PORT = 2

    def __init__(self, *args, **kwargs):
        # Initialize the parent class (SwitchController)
        super().__init__(*args, **kwargs)
        # Create a list to store static port forwarding rules for the API
        self.port_forwarding_rules = []

    def get_nat_translations(self):
        """Task 3: List active NAT translations."""
        translations = []
        try:
            entries = self.read_table("MyIngress.t_pat_out")
            for e in entries:
                if 'matches' in e:
                    translations.append(e['matches'])
        except Exception as e:
            print(f"Error reading tables: {e}")
        return translations

    def add_port_forwarding_rule(self, internal_ip, internal_port, external_port):
        """Task 3: Add static Port Forwarding."""
        try:
            print(
                f"[{self.switch_id}] Adding Port Forward: Public:{external_port} -> {internal_ip}:{internal_port}")

            self.port_forwarding_rules.append({
                "internal_ip": internal_ip,
                "internal_port": internal_port,
                "external_port": external_port
            })

            # Install Inbound Rule
            self.switch.WriteTableEntry(
                self.p4info_helper.buildTableEntry(
                    table_name="MyIngress.t_pat_in",
                    match_fields={
                        "hdr.ipv4.srcAddr": ("0.0.0.0", "0.0.0.0"),
                        "hdr.ipv4.dstAddr": str(self.PUBLIC_IP),
                        "hdr.ipv4.protocol": 6,
                        "hdr.tcp.srcPort": (0, 0),
                        "hdr.tcp.dstPort": (int(external_port), 65535),
                        "hdr.udp.srcPort": (0, 0),
                        "hdr.udp.dstPort": (0, 0)
                    },
                    action_name="MyIngress.pat_rewrite_dst_port",
                    action_params={
                        "new_dst": str(internal_ip),
                        "new_port": int(internal_port)
                    },
                    priority=100
                )
            )
            return True
        except Exception as e:
            print(f"Error adding forwarding rule: {e}")
            import traceback
            traceback.print_exc()
            return False

    def send_tcp_rst(self, pkt):
        """Task 3: Generate and send a TCP RST packet."""
        try:
            # Parse layers
            if IP in pkt:
                ip_layer = pkt[IP]
            else:
                return
            if TCP in pkt:
                tcp_layer = pkt[TCP]
            else:
                return

            # Construct RST Packet
            # Scapy expects strings for IPs, Integers for Ports/Seq/Ack
            ether_src = pkt[Ether].dst
            ether_dst = pkt[Ether].src
            ip_src = ip_layer.dst
            ip_dst = ip_layer.src
            sport = int(tcp_layer.dport)
            dport = int(tcp_layer.sport)

            # Calculate correct Sequence and Ack numbers
            # If we are rejecting a SYN, we ACK the SYN's sequence number + 1
            ack_val = int(tcp_layer.seq) + 1

            # Build Packet
            rst_pkt = Ether(src=ether_src, dst=ether_dst) / \
                IP(src=ip_src, dst=ip_dst) / \
                TCP(sport=sport, dport=dport, flags="RA",
                    seq=0, ack=ack_val)

            packet_out = self.p4info_helper.buildPacketOut(
                payload=bytes(rst_pkt),
                metadata={"egress_port": int(self.EXTERNAL_PORT)}
            )
            self.switch.PacketOut(packet_out)
            print(f"[{self.switch_id}] Sent TCP RST to {ip_dst}")

        except Exception as e:
            print(f"Error sending RST: {e}")

    def handle_packet(self, packetin):
        try:
            # Parse packet
            data = packetin.packet.payload
            pkt = Ether(data)

            if IP not in pkt:
                return

            ip_layer = pkt[IP]
            protocol = int(ip_layer.proto)

            # Identify ports
            src_port = 0
            dst_port = 0

            if TCP in pkt:
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
            elif UDP in pkt:
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)

            # Case 1: Outbount (Home -> Internet)
            if ip_layer.src.startswith("192.168.0."):
                print(
                    f"[{self.switch_id}] New Outbound Flow: {ip_layer.src}:{src_port} -> {ip_layer.dst}:{dst_port}")

                tcp_mask = 65535 if protocol == 6 else 0
                udp_mask = 65535 if protocol == 17 else 0

                # Outbound rule
                try:
                    self.switch.WriteTableEntry(
                        self.p4info_helper.buildTableEntry(
                            table_name="MyIngress.t_pat_out",
                            match_fields={
                                "hdr.ipv4.srcAddr": ip_layer.src,
                                "hdr.ipv4.dstAddr": ip_layer.dst,
                                "hdr.ipv4.protocol": protocol,
                                "hdr.tcp.srcPort": (src_port, tcp_mask),
                                "hdr.tcp.dstPort": (dst_port, tcp_mask),
                                "hdr.udp.srcPort": (src_port, udp_mask),
                                "hdr.udp.dstPort": (dst_port, udp_mask)
                            },
                            action_name="MyIngress.pat_rewrite_src",
                            action_params={"new_src": self.PUBLIC_IP}
                        )
                    )
                except Exception as e:
                    print(
                        f"[{self.switch_id}] Error installing OUTBOUND rule: {e}")

                # Inbound Rule
                try:
                    self.switch.WriteTableEntry(
                        self.p4info_helper.buildTableEntry(
                            table_name="MyIngress.t_pat_in",
                            match_fields={
                                "hdr.ipv4.srcAddr": (ip_layer.dst, "255.255.255.255"),
                                "hdr.ipv4.dstAddr": self.PUBLIC_IP,
                                "hdr.ipv4.protocol": protocol,
                                "hdr.tcp.srcPort": (dst_port, tcp_mask),
                                "hdr.tcp.dstPort": (src_port, tcp_mask),
                                "hdr.udp.srcPort": (dst_port, udp_mask),
                                "hdr.udp.dstPort": (src_port, udp_mask)
                            },
                            action_name="MyIngress.pat_rewrite_dst",
                            action_params={"new_dst": ip_layer.src},
                            priority=10
                        )
                    )
                except Exception as e:
                    print(
                        f"[{self.switch_id}] Error installing INBOUND rule: {e}")

                # Forward the packet
                packet_out = self.p4info_helper.buildPacketOut(
                    payload=bytes(data), metadata={"egress_port": self.EXTERNAL_PORT}
                )
                self.switch.PacketOut(packet_out)

            # CASE 2: Incoming Traffic (Internet -> Home)
            # The packet missed the P4 tables.
            else:
                if TCP in pkt:
                    print(
                        f"[{self.switch_id}] Connection refused (sending RST) for {ip_layer.src}:{src_port} -> {ip_layer.dst}:{dst_port}")
                    self.send_tcp_rst(pkt)
                else:
                    print(
                        f"[{self.switch_id}] Dropping unsolicited Packet from {ip_layer.src}")

        except Exception as e:
            print(f"[{self.switch_id}] CRITICAL ERROR in handle_packet: {e}")
            import traceback
            traceback.print_exc()


def main(switches_config=None):
    """
    Main controller function that supports multiple switches.

    Args:
        switches_config: List of switch configurations, each containing:
            - switch_id: Identifier for the switch (e.g., 's1', 's2')
            - address: gRPC address (e.g., '127.0.0.1:50001')
            - device_id: Device ID for the switch
            - config_file: Path to runtime config JSON file
            - controller_class: Class to use for this switch (Switch1Controller or Switch2Controller)
    """
    global controllers, threads

    # Default to single switch if no config provided (backward compatibility)
    if switches_config is None or len(switches_config) == 0:
        log.info("Configuration file is empty or not provided, exiting....")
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
    parser = argparse.ArgumentParser(description="SCC333 P4Runtime Controller")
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
