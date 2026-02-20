/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

/*
 * Define the headers the program will recognize
 */
 #define CPU_PORT 255

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

typedef bit<32> ip4_addr_t;
typedef bit<48> mac_addr_t;

header Ethernet_t {
    mac_addr_t dstAddr;
    mac_addr_t srcAddr;
    bit<16> etherType;
}

header IPv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    tos;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4_addr_t srcAddr;
    ip4_addr_t dstAddr;
}

header TCP_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<32> seqNo;
    bit<32> ackNo;
    bit<4>  dataOffset;
    bit<3>  res;
    bit<3>  ecn;
    bit<6>  ctrl;
    bit<16> window;
    bit<16> checksum;
    bit<16> urgentPtr;
}

header UDP_t {
    bit<16> srcPort;
    bit<16> dstPort;
    bit<16> length_;
    bit<16> checksum;
}

struct metadata {
    bit<16>     l4Len; // checksum calculation: TCP hdr len + TCP payload len in bytes.
}

struct headers {
    Ethernet_t ethernet;
    IPv4_t     ipv4;
    TCP_t      tcp;
    UDP_t      udp;

}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            0x0800: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
            6: parse_tcp;
            17: parse_udp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        transition accept;
    }

}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {  }
}


/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

// -----------------------------------------------------------------------
// Task 2 (PAT) - Ingress logic for switch s1.
// Spec: Translate home host IPs (192.168.0.x) to the public IP (192.168.10.2)
// for outbound TCP/UDP flows. Perform reverse translation for return traffic.
// Drop (via controller) inbound packets with no matching established flow.
//
// Task 3 (Port Forwarding) - also handled here.
// Spec: Forward inbound traffic on specific external ports to internal hosts,
// using per-connection flow rules installed by the controller.
// Non-IPv4 packets (e.g. ARP) pass through unmodified via the parser default.
// -----------------------------------------------------------------------
control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    // Task 2: Rewrites source IP for outbound PAT (192.168.0.x -> 192.168.10.2).
    action pat_rewrite_src(ip4_addr_t new_src) {
        hdr.ipv4.srcAddr = new_src;
    }

    // CHANGE: Rewrites source IP AND source port for port-forwarding return traffic.
    // Needed so that cloud1 sees the reply coming from 192.168.10.2:80 (the original
    // external port) rather than 192.168.10.2:8080 (the internal port), which would
    // cause cloud1 to send subsequent packets to port 8080 instead of port 80.
    action pat_rewrite_src_port(ip4_addr_t new_src, bit<16> new_port) {
        hdr.ipv4.srcAddr = new_src;
        if (hdr.tcp.isValid()) {
            hdr.tcp.srcPort = new_port;
        }
        if (hdr.udp.isValid()) {
            hdr.udp.srcPort = new_port;
        }
    }

    // Task 2: Rewrites destination IP for inbound return traffic (192.168.10.2 -> 192.168.0.x).
    action pat_rewrite_dst(ip4_addr_t new_dst) {
        hdr.ipv4.dstAddr = new_dst;
    }

    // Task 3: Rewrites destination IP AND port for port forwarding.
    // Maps external port (e.g. 80) to the internal host:port (e.g. 192.168.0.10:8080).
    action pat_rewrite_dst_port(ip4_addr_t new_dst, bit<16> new_port) {
        hdr.ipv4.dstAddr = new_dst;
        if (hdr.tcp.isValid()) {
            hdr.tcp.dstPort = new_port;
        }
        if (hdr.udp.isValid()) {
            hdr.udp.dstPort = new_port;
        }
    }

    // Drops the packet
    action drop() {
        mark_to_drop(standard_metadata);
    }

    // Sends packet to the Python Controller (to learn new flows)
    action send_to_controller() {
        standard_metadata.egress_spec = CPU_PORT; // overrides the default port
    }

    action no_action() {}

    // Task 2 & 3: Outbound table for packets leaving the home network (port 1 -> port 2).
    // Task 2: Per-flow rules installed by controller rewrite src IP to public IP.
    // Task 3: Port-forwarding return rules rewrite src IP+port back to external port.
    // Default action sends unmatched packets to the controller to install a new flow rule.
    table t_pat_out {
        key = {
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.ipv4.protocol: exact;
            hdr.tcp.srcPort: ternary;
            hdr.tcp.dstPort: ternary;
            hdr.udp.srcPort: ternary;
            hdr.udp.dstPort: ternary;
        }
        actions = {
            pat_rewrite_src;
            pat_rewrite_src_port; // CHANGE: Added to support port-forwarding return traffic src port rewrite
            send_to_controller;
            no_action;
        }
        default_action = send_to_controller;
    }

    // Task 2 & 3: Inbound table for packets arriving from the internet (port 2 -> port 1).
    // Task 2: Per-flow rules rewrite dst IP from public IP back to the home host.
    // Task 3: Port-forwarding rules rewrite dst IP+port to the internal host:port.
    // Default action sends unmatched packets to the controller (Task 2: to drop unsolicited
    // connections; Task 3: to check port forwarding rules and send TCP RST if none match).
    table t_pat_in {
        key = {
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.ipv4.protocol: exact;
            hdr.tcp.srcPort: ternary;
            hdr.tcp.dstPort: ternary;
            hdr.udp.srcPort: ternary;
            hdr.udp.dstPort: ternary;
        }
        actions = {
            pat_rewrite_dst;
            pat_rewrite_dst_port;
            drop;
            send_to_controller;
            no_action;
        }
        // Send to controller (to generate TCP RST if needed)
        default_action = send_to_controller;
    }

    apply {
        if (standard_metadata.ingress_port == 1) {
            // Send packets from port 1 to port 2
            standard_metadata.egress_spec = 2;
        } else {
            // Send packet from port 2 to port 1
            standard_metadata.egress_spec = 1;
        }

        // Task 2 & 3: Apply PAT translation to IPv4 packets only.
        // Direction is determined by ingress port: port 1 = home network, port 2 = internet.
        // Non-IPv4 packets (e.g. ARP between routers) are forwarded unmodified.
        if (hdr.ipv4.isValid()) {
            if (standard_metadata.ingress_port == 1) {
                // Task 2: Outbound (Home -> Internet).
                // Hit: rewrites src IP to public IP. Miss: controller installs a new flow rule.
                t_pat_out.apply();
            } else {
                // Task 2 & 3: Inbound (Internet -> Home).
                // Hit: rewrites dst IP back to home host. Miss: controller checks port
                // forwarding rules (Task 3) or sends TCP RST for unsolicited connections.
                t_pat_in.apply();
            }
        }

        // Commented out for comapitbility with docker
        // log_msg("Packet from port {} to port {}\n", {standard_metadata.ingress_port, standard_metadata.egress_spec});

        // Calculate L4 header length for checksum calculation in the egress pipeline
        if (hdr.ipv4.isValid()) {
            meta.l4Len = hdr.ipv4.totalLen - ((bit<16>)(hdr.ipv4.ihl) << 2);
        }
    }

}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers  hdr, inout metadata meta) {
    apply { 
        // This block do not use any if statement to check the validity of the header, as it is embedded in the update_checksum funciton.

        // IPv4 checksum calculation
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.tos,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);

        // TCP checksum calculation
        update_checksum_with_payload(hdr.tcp.isValid(),
            { hdr.ipv4.srcAddr,
                hdr.ipv4.dstAddr,
                8w0,
                hdr.ipv4.protocol,
                meta.l4Len,
                hdr.tcp.srcPort,
                hdr.tcp.dstPort,
                hdr.tcp.seqNo,
                hdr.tcp.ackNo,
                hdr.tcp.dataOffset,
                hdr.tcp.res,
                hdr.tcp.ecn,
                hdr.tcp.ctrl,
                hdr.tcp.window,
                16w0,
                hdr.tcp.urgentPtr
            },
            hdr.tcp.checksum, HashAlgorithm.csum16);

            // UDP checksum calculation
            update_checksum_with_payload(hdr.udp.isValid(),
                { hdr.ipv4.srcAddr,
                    hdr.ipv4.dstAddr,
                    8w0,
                    hdr.ipv4.protocol,
                    meta.l4Len,
                    hdr.udp.srcPort,
                    hdr.udp.dstPort,
                    hdr.udp.length_,
                    16w0 // checksum
                },
                hdr.udp.checksum, HashAlgorithm.csum16);      

    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
		// parsed headers have to be added again into the packet
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
	}
}

/*************************************************************************
***********************  S W I T C H  *******************************
*************************************************************************/

V1Switch(
	MyParser(),
	MyVerifyChecksum(),
	MyIngress(),
	MyEgress(),
	MyComputeChecksum(),
	MyDeparser()
) main;