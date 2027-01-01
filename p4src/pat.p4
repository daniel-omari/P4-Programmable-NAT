/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

// Many-to-one NAT (PAT / NAPT) for the home network's switch.
// Port 1 faces the home router, port 2 faces the internet.

#define CPU_PORT 255
#define HOME_PORT 1
#define INTERNET_PORT 2

const bit<16> TYPE_IPV4 = 0x0800;
const bit<8> PROTO_ICMP = 1;
const bit<8> PROTO_TCP = 6;
const bit<8> PROTO_UDP = 17;

/*************************************************************************
*********************** H E A D E R S  ***********************************
*************************************************************************/

typedef bit<9>  port_t;
typedef bit<32> ip4_addr_t;
typedef bit<48> mac_addr_t;

// Sent to the controller in front of a packet the tables don't know.
@controller_header("packet_in")
header packet_in_t {
    port_t ingress_port;
    bit<7> _pad;
}

// Sent by the controller in front of a packet it wants forwarded.
@controller_header("packet_out")
header packet_out_t {
    port_t port;
    bit<1> translate; // 1: treat as just received on `port`. 0: send out of `port` as it is.
    bit<6> _pad;
}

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

// ICMP echo. Pings have no ports, so the identifier plays that part (RFC 5508).
header ICMP_echo_t {
    bit<8>  type;
    bit<8>  code;
    bit<16> checksum;
    bit<16> identifier;
    bit<16> seqNo;
}

struct metadata {
    port_t  in_port;   // where the packet came from, also for packets the controller sends back
    bit<1>  direct;    // the controller chose the output port, so skip the tables
    bit<16> srcPort;   // the flow's ports, whichever protocol carries them
    bit<16> dstPort;
    bit<16> l4Len;     // checksum calculation: L4 header + payload length in bytes
}

struct headers {
    packet_out_t packet_out;
    packet_in_t  packet_in;
    Ethernet_t   ethernet;
    IPv4_t       ipv4;
    TCP_t        tcp;
    UDP_t        udp;
    ICMP_echo_t  icmp;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        meta.in_port = standard_metadata.ingress_port;
        meta.direct = 0;
        meta.srcPort = 0;
        meta.dstPort = 0;
        meta.l4Len = 0;
        transition select(standard_metadata.ingress_port) {
            CPU_PORT: parse_packet_out;
            default: parse_ethernet;
        }
    }

    state parse_packet_out {
        packet.extract(hdr.packet_out);
        meta.in_port = hdr.packet_out.port;
        meta.direct = ~hdr.packet_out.translate;
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        // Only whole packets without IP options carry the L4 header at a known place.
        // flags[0:0] is "more fragments".
        transition select(hdr.ipv4.ihl, hdr.ipv4.flags[0:0], hdr.ipv4.fragOffset, hdr.ipv4.protocol) {
            (5, 0, 0, PROTO_TCP): parse_tcp;
            (5, 0, 0, PROTO_UDP): parse_udp;
            (5, 0, 0, PROTO_ICMP): parse_icmp;
            default: accept;
        }
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        meta.srcPort = hdr.tcp.srcPort;
        meta.dstPort = hdr.tcp.dstPort;
        transition accept;
    }

    state parse_udp {
        packet.extract(hdr.udp);
        meta.srcPort = hdr.udp.srcPort;
        meta.dstPort = hdr.udp.dstPort;
        transition accept;
    }

    state parse_icmp {
        transition select(packet.lookahead<bit<8>>()) {
            8: parse_echo; // request
            0: parse_echo; // reply
            default: accept;
        }
    }

    state parse_echo {
        packet.extract(hdr.icmp);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M    V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {
        verify_checksum(hdr.ipv4.isValid() && hdr.ipv4.ihl == 5,
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.tos, hdr.ipv4.totalLen,
              hdr.ipv4.identification, hdr.ipv4.flags, hdr.ipv4.fragOffset,
              hdr.ipv4.ttl, hdr.ipv4.protocol, hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum, HashAlgorithm.csum16);
    }
}


/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    // Packets per flow. The controller reads these to find flows that have gone quiet.
    direct_counter(CounterType.packets) c_pat_out;
    direct_counter(CounterType.packets) c_pat_in;

    // Outbound: the private source becomes the public IP and the flow's public port.
    action pat_rewrite_src(ip4_addr_t new_src, bit<16> new_port) {
        hdr.ipv4.srcAddr = new_src;
        if (hdr.tcp.isValid()) {
            hdr.tcp.srcPort = new_port;
        } else if (hdr.udp.isValid()) {
            hdr.udp.srcPort = new_port;
        } else if (hdr.icmp.isValid()) {
            hdr.icmp.identifier = new_port;
        }
        c_pat_out.count();
    }

    // Inbound: the public IP and port become the private host and port again.
    // Return traffic and port forwarding both use this.
    action pat_rewrite_dst(ip4_addr_t new_dst, bit<16> new_port) {
        hdr.ipv4.dstAddr = new_dst;
        if (hdr.tcp.isValid()) {
            hdr.tcp.dstPort = new_port;
        } else if (hdr.udp.isValid()) {
            hdr.udp.dstPort = new_port;
        } else if (hdr.icmp.isValid()) {
            hdr.icmp.identifier = new_port;
        }
        c_pat_in.count();
    }

    action drop() {
        mark_to_drop(standard_metadata);
    }

    // First packet of an unknown flow: let the controller decide.
    action send_to_controller() {
        standard_metadata.egress_spec = CPU_PORT;
        hdr.packet_in.setValid();
        hdr.packet_in.ingress_port = meta.in_port;
        hdr.packet_in._pad = 0;
    }

    table t_pat_out {
        key = {
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.ipv4.protocol: exact;
            meta.srcPort: exact;
            meta.dstPort: exact;
        }
        actions = {
            pat_rewrite_src;
            @defaultonly send_to_controller;
        }
        const default_action = send_to_controller;
        counters = c_pat_out;
        size = 8192;
    }

    table t_pat_in {
        key = {
            hdr.ipv4.srcAddr: exact;
            hdr.ipv4.dstAddr: exact;
            hdr.ipv4.protocol: exact;
            meta.srcPort: exact;
            meta.dstPort: exact;
        }
        actions = {
            pat_rewrite_dst;
            @defaultonly send_to_controller;
        }
        const default_action = send_to_controller;
        counters = c_pat_in;
        size = 8192;
    }

    apply {
        hdr.packet_out.setInvalid();

        if (standard_metadata.checksum_error == 1) {
            drop();
        } else if (meta.direct == 1) {
            standard_metadata.egress_spec = meta.in_port;
        } else {
            if (meta.in_port == HOME_PORT) {
                standard_metadata.egress_spec = INTERNET_PORT;
            } else {
                standard_metadata.egress_spec = HOME_PORT;
            }

            if (hdr.ipv4.isValid()) {
                if (hdr.tcp.isValid() || hdr.udp.isValid() || hdr.icmp.isValid()) {
                    if (meta.in_port == HOME_PORT) {
                        if (hdr.icmp.isValid()) { meta.srcPort = hdr.icmp.identifier; }
                        t_pat_out.apply();
                    } else {
                        if (hdr.icmp.isValid()) { meta.dstPort = hdr.icmp.identifier; }
                        t_pat_in.apply();
                    }
                } else {
                    // Nothing to tell its flow by (a fragment, other protocols), so a
                    // private address would leak out or an unsolicited packet get in.
                    drop();
                }
            }
        }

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
        // Each update is skipped when its header isn't valid (the first argument).
        update_checksum(
            hdr.ipv4.isValid() && hdr.ipv4.ihl == 5,
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.tos, hdr.ipv4.totalLen,
              hdr.ipv4.identification, hdr.ipv4.flags, hdr.ipv4.fragOffset,
              hdr.ipv4.ttl, hdr.ipv4.protocol, hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum, HashAlgorithm.csum16);

        update_checksum_with_payload(
            hdr.tcp.isValid(),
            { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, 8w0, hdr.ipv4.protocol, meta.l4Len,
              hdr.tcp.srcPort, hdr.tcp.dstPort, hdr.tcp.seqNo, hdr.tcp.ackNo,
              hdr.tcp.dataOffset, hdr.tcp.res, hdr.tcp.ecn, hdr.tcp.ctrl,
              hdr.tcp.window, 16w0, hdr.tcp.urgentPtr },
            hdr.tcp.checksum, HashAlgorithm.csum16);

        // A UDP checksum of zero means "not used", so leave those alone.
        update_checksum_with_payload(
            hdr.udp.isValid() && hdr.udp.checksum != 0,
            { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, 8w0, hdr.ipv4.protocol, meta.l4Len,
              hdr.udp.srcPort, hdr.udp.dstPort, hdr.udp.length_, 16w0 },
            hdr.udp.checksum, HashAlgorithm.csum16);

        update_checksum_with_payload(
            hdr.icmp.isValid(),
            { hdr.icmp.type, hdr.icmp.code, 16w0, hdr.icmp.identifier, hdr.icmp.seqNo },
            hdr.icmp.checksum, HashAlgorithm.csum16);
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        // Only valid headers are emitted, so packet_in is added for the controller alone.
        packet.emit(hdr.packet_in);
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.udp);
        packet.emit(hdr.icmp);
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
