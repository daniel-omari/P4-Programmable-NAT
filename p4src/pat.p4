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

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    // Rewrites source IP for outbound PAT
    action pat_rewrite_src(ip4_addr_t new_src) {
        hdr.ipv4.srcAddr = new_src;
    }

    // T3: Rewrites source IP AND source port for port-forwarding return traffic
    action pat_rewrite_src_port(ip4_addr_t new_src, bit<16> new_port) {
        hdr.ipv4.srcAddr = new_src;
        if (hdr.tcp.isValid()) {
            hdr.tcp.srcPort = new_port;
        }
        if (hdr.udp.isValid()) {
            hdr.udp.srcPort = new_port;
        }
    }

    // Rewrites destination IP for inbound return traffic
    action pat_rewrite_dst(ip4_addr_t new_dst) {
        hdr.ipv4.dstAddr = new_dst;
    }

    // T3: Rewrites destination IP AND port for port forwarding.
    // Maps external port to the internal host:port.
    action pat_rewrite_dst_port(ip4_addr_t new_dst, bit<16> new_port) {
        hdr.ipv4.dstAddr = new_dst;
        if (hdr.tcp.isValid()) {
            hdr.tcp.dstPort = new_port;
        }
        if (hdr.udp.isValid()) {
            hdr.udp.dstPort = new_port;
        }
    }

    action drop() {
        mark_to_drop(standard_metadata);
    }

    // Sends packet to the controller for reactive flow installation
    action send_to_controller() {
        standard_metadata.egress_spec = CPU_PORT;
    }

    action no_action() {}

    // Outbound table (port 1 -> port 2)
    // Per-flow rules rewrite src IP to the public IP
    // Port-forwarding return rules also rewrite src port
    // Default: send to controller to install a new flow rule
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
            pat_rewrite_src_port;
            send_to_controller;
            no_action;
        }
        default_action = send_to_controller;
    }

    // Inbound table (2 -> 1)
    // Per-flow rules rewrite dst IP back to the home host
    // Port-forwarding rules rewrite dst IP+port to the internal host:port
    // Default: send to controller, check port forwarding / send TCP RST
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

        // DEBUG: Commented out for docker compatibility!
        //log_msg("Packet from port {} to port {}\n", {standard_metadata.ingress_port, standard_metadata.egress_spec});

        if (hdr.ipv4.isValid()) {
            if (standard_metadata.ingress_port == 1) {
                t_pat_out.apply();
            } else {
                t_pat_in.apply();
            }
        }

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