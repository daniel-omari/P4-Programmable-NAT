# P4 Programmable NAT / PAT

[![CI](https://github.com/daniel-omari/P4-Programmable-NAT/actions/workflows/ci.yml/badge.svg)](https://github.com/daniel-omari/P4-Programmable-NAT/actions/workflows/ci.yml)

A software-defined NAT/PAT system that implements network address translation entirely in
the P4 data plane, paired with a Python P4Runtime controller that manages the translation
state and enforces a stateful firewall. Built for the Programmable Networks module (SCC.333)
at Lancaster University.

## Overview

The project recreates the behaviour of a home or edge router on two programmable switches.
A PAT switch sits between a private home network and the wider internet and performs
many-to-one translation, so a whole private subnet can share a single public IP. A second
NAT switch performs static one-to-one translation between a pair of server networks.

The split between data plane and control plane is the point of the project. The data plane
(the P4 programs) rewrites packets on the switch itself. The control plane
(`controller.py`) connects to each switch over gRPC and P4Runtime, installs the compiled
forwarding pipeline, manages the match-action table entries, and reacts to any packet the
switch cannot translate on its own.

## Network features

- **Static NAT (`nat.p4`, switch `s2`):** a one-to-one mapping that rewrites source and
  destination IP addresses as traffic crosses the boundary between two networks.
- **Dynamic PAT / NAPT (`pat.p4`, switch `s1`):** the many-to-one translation a real home
  router performs. A whole private subnet shares one public IP, with connections kept
  distinct by rewriting the transport-layer port as well as the IP. Two hosts can use the
  same source port at once, and each gets its own public port.
- **Ping through PAT:** ICMP has no ports, so echo requests are kept apart by rewriting
  their identifier instead.
- **Reactive flow installation:** the first packet of an unknown outbound flow is punted to
  the controller, which installs matching forward and reverse rules and sends the packet on.
  Every later packet of that flow is translated entirely in the data plane with no
  controller involvement.
- **Idle timeouts:** the switch counts packets per flow. Flows that stop moving are removed
  and their public port is freed.
- **Port forwarding:** internal services can be exposed on a public port, configured at
  runtime through the REST API.
- **Stateful inbound filtering:** an unsolicited inbound TCP connection that matches no
  translation or port-forward rule is refused by having the controller build and send a
  TCP RST. This gives the NAT a default-deny posture and makes it act as a security boundary.

## How it works

**Data plane (P4).** Each switch parses Ethernet, IPv4, TCP and UDP, matches packets against
its tables (`t_nat_src` and `t_nat_dst` on the NAT switch, `t_pat_out` and `t_pat_in` on the
PAT switch), rewrites the relevant addresses and ports in place, and recomputes the IPv4 and
L4 checksums in the egress pipeline. A packet that matches no entry hits the table default
action; on the PAT switch that action sends the packet to the controller (`CPU_PORT`) with a
small header saying which port it came in on.

**Control plane (Python).** `controller.py` opens a P4Runtime session to each switch, pushes
the forwarding pipeline, and runs a packet-processing loop per switch. When a packet arrives
it decides whether to install a new PAT translation, apply a configured port-forward rule, or
refuse the connection with a TCP RST. The current state can be inspected and changed at
runtime through a small Flask REST API.

## Topology

A private home network sits behind the PAT switch. Web and cloud server networks sit behind
the NAT switch. Linux routers and the two BMv2 switches are wired together to emulate a small
internet.

```
   Home network (private)                           Server networks
   192.168.0.0/24                                    10.0.0.0/16, 10.10.0.0/16
   +------------+                                    +------------+
   | homePC     |      s1 (PAT)        s2 (NAT)       | web1 / web2|
   | tablet     |     +--------+      +--------+      | cloud1     |
   | phone      |--+--| pat.p4 |--+ +-| nat.p4 |--+---|            |
   +------------+  |  +---+----+  | | +---+----+  |   +------------+
              home router |    [ internet ]  |  web/cloud routers
                          |      router      |
                          |  P4Runtime/gRPC  |
                          +--------+---------+
                                   |
                          +--------+--------+
                          |  controller.py  |  (Python control plane
                          |  + Flask REST   |   + REST API on :8080)
                          +-----------------+
```

## REST API

The controller serves a small JSON API on port 8080, published on this machine only.

| Method and path | Purpose |
|---|---|
| `GET /api/status` | Health check that reports the number of connected switches. |
| `GET /api/switches` | List the connected switches and their addresses. |
| `GET /api/nat` | Active PAT translations with their packet counts, read directly from the P4 tables. |
| `GET /api/port-forwards` | Configured port-forwarding rules. |
| `POST /api/port-forwards` | Add a rule: `{"internal_ip", "internal_port", "external_port"}`. |
| `DELETE /api/port-forwards/<external_port>` | Remove a rule and close the port. |

## Components

- `p4src/nat.p4`: static one-to-one NAT data-plane program, loaded onto switch `s2`.
- `p4src/pat.p4`: dynamic PAT/NAPT and port forwarding data-plane program, loaded onto `s1`.
- `controller.py`: the P4Runtime control plane and Flask REST API, with a `NATController` and
  a `PATController` built on a shared base class.
- `ports.py`: hands out public ports to flows, and takes them back.
- `controller.json`: declares which switches to connect to and the P4 artifacts each one uses.
- `mininet/topo.py`: the Mininet topology (hosts, Linux routers, switches and links).
- `mininet/whoami.py`: a tiny HTTP server run on each host that returns the caller's source
  address, used to confirm that translation is working.
- `mininet/check.py`: the end-to-end checks, with real traffic between the hosts.
- `tests/`: unit tests for the controller and the port pool.
- `proto/` and `util/`: the P4Runtime protobuf definitions and client libraries, vendored from
  the p4lang tutorials (Apache-2.0).

## Tech stack

- P4_16 on the `v1model` architecture for the data-plane programs.
- BMv2 and Stratum software switches to run the compiled P4.
- Mininet for the emulated network topology.
- P4Runtime, gRPC and Protocol Buffers for the control-plane API.
- Python 3 with Flask for the REST API and Scapy for building the TCP RST packets.
- Docker and docker-compose for a reproducible switch and Mininet environment.
- Make to build the P4 programs and orchestrate the multi-process system.

## Running

You only need Docker (with Compose) and `make`. All images are public.

```bash
make start    # compile the P4 programs, then start the network and the controller
make mn-cli   # open the Mininet CLI (Ctrl-D detaches, the network keeps running)
```

Generate some traffic from the Mininet CLI. The server replies with the address it saw,
which is the home network's public IP:

```
mininet> homePC curl -s http://10.10.0.32:8080
{"server": "cloud1", "src_ip": "192.168.10.2", "src_port": 50152}
mininet> tablet ping -c 3 cloud1
```

Then look at the translations from another terminal, or open a port:

```bash
curl localhost:8080/api/nat

# expose homePC's port 8080 on public port 9090
curl localhost:8080/api/port-forwards -H "Content-Type: application/json" \
     -d '{"internal_ip": "192.168.0.10", "internal_port": 8080, "external_port": 9090}'
```

`make controller` follows the controller's log, and `make stop` shuts everything down.

## Testing

```bash
make test-network   # 11 end-to-end checks on the running switches
make test           # unit tests for the controller
```

`make test-network` starts the whole system and sends real traffic through it: three hosts
using the same source port at once, pings from two hosts, static NAT, refused and forwarded
inbound connections, and idle flows expiring. CI runs both on every push.

## Scope

This is an educational project. Choices such as the fixed set of NAT mappings, the in-memory
port-forward table, and the lack of an ARP responder are appropriate for a coursework demo
but would need more work for any real deployment. IP fragments are dropped, and so are ICMP
errors, so path MTU discovery doesn't work through the PAT switch. It is released under the Apache License 2.0
(see LICENSE). The protobuf definitions in `proto/` and the client libraries in `util/` are
vendored from the p4lang tutorials and keep their original Apache-2.0 headers; see NOTICE for
details.
