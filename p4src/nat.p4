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
// Task 1 (Basic NAT) - Ingress logic for switch s2.
// Spec: Translate IP addresses between 10.0.0.0/16 (web) and 10.20.0.0/16
// (external) in both directions using static table lookups.
// Non-IPv4 packets (e.g. ARP) pass through unmodified via the parser default.
// -----------------------------------------------------------------------
control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    // Task 1: Rewrites the source IP for outbound traffic (10.0.0.x -> 10.20.0.x).
    action nat_rewrite_src(ip4_addr_t new_src) {
        hdr.ipv4.srcAddr = new_src;
    }

    // Task 1: Rewrites the destination IP for inbound traffic (10.20.0.x -> 10.0.0.x).
    action nat_rewrite_dst(ip4_addr_t new_dst) {
        hdr.ipv4.dstAddr = new_dst;
    }

    action no_action() {} // default action that does nothing

    // Task 1: Outbound table - matches on src IP and rewrites it to the external address.
    // Populated at startup by NATController.configure() for each web host.
    table t_nat_src {
        key = {
            hdr.ipv4.srcAddr: exact;
        }
        actions = {
            nat_rewrite_src;
            no_action;
        }
        default_action = no_action;
    }

    // Task 1: Inbound table - matches on dst IP and rewrites it to the internal address.
    // Populated at startup by NATController.configure() for each web host.
    table t_nat_dst {
        key = {
            hdr.ipv4.dstAddr: exact;
        }
        actions = {
            nat_rewrite_dst;
            no_action;
        }
        default_action = no_action;
    }

    apply {
        if (standard_metadata.ingress_port == 1) {
            // Send packets from port 1 to port 2
            standard_metadata.egress_spec = 2;
        } else {
            // Send packet from port 2 to port 1
            standard_metadata.egress_spec = 1;
        }

        // Commented out for compatibility with docker
        //log_msg("Packet from port {} to port {}\n", {standard_metadata.ingress_port, standard_metadata.egress_spec});

        // Task 1: Apply NAT translation to IPv4 packets only.
        // Both tables are applied unconditionally - each will hit at most one entry
        // per packet (a packet will either match t_nat_src or t_nat_dst, not both).
        // Non-IPv4 packets (e.g. ARP) are forwarded unmodified since this block is skipped.
        if (hdr.ipv4.isValid()) {
            t_nat_src.apply(); // Task 1: rewrite src IP if packet is from the web subnet
            t_nat_dst.apply(); // Task 1: rewrite dst IP if packet is bound for the web subnet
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