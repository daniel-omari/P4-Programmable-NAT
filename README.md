# P4-Programmable NAT / PAT

A software-defined networking project that implements **Network Address
Translation (NAT)** and **Port Address Translation (PAT / NAPT)** entirely in
the **data plane**, using the [P4](https://p4.org/) language. Instead of relying
on a fixed-function router, the packet-rewriting logic is *programmed* onto
software switches, and a Python control plane manages translation state over
[P4Runtime](https://p4.org/p4-runtime/).

The whole thing runs as a virtual network in Mininet on BMv2/Stratum software
switches, so the entire home-router-style NAT — including a stateful firewall
that drops unsolicited inbound connections — can be built, broken, and inspected
on a single machine.

> Originally built for the SCC.333 (Programmable Networks) module at Lancaster
> University. This repository is a cleaned-up version of that coursework.

## What it does

The project recreates the core behaviour of a home/edge router on two
programmable switches:

- **Static NAT (`nat.p4`, switch `s2`)** — a one-to-one mapping that rewrites
  source and destination IP addresses as traffic crosses the boundary between
  two networks.
- **Dynamic PAT / NAPT (`pat.p4`, switch `s1`)** — the many-to-one translation
  a real home router performs: a whole private subnet shares a single public IP,
  distinguished by rewriting the transport-layer **port** as well as the IP. New
  outbound flows are set up *reactively* — the first packet of an unknown flow is
  punted to the controller, which installs the matching translation rules, and
  subsequent packets are switched entirely in the data plane.
- **Port forwarding** — externally reachable services behind PAT, configured at
  runtime through a REST API (e.g. expose internal `192.168.0.10:8080` on a
  public port).
- **Stateful inbound filtering** — unsolicited inbound TCP connections that match
  no translation or port-forward rule are rejected by having the controller
  synthesise and send a **TCP RST**, mirroring the "default-deny" posture that
  makes NAT act as a security boundary.

## Network topology

A private home network sits behind the PAT switch; web/cloud server networks sit
behind the NAT switch. Linux routers and the BMv2 switches are wired together to
emulate a small internet.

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
                          |  controller.py  |  <- Python control plane
                          |  + Flask REST   |
                          +-----------------+
```

The data plane (P4 switches) does the packet rewriting; the control plane
(`controller.py`) connects to both switches over gRPC, installs the compiled
pipeline, manages match-action table entries, and handles the packet-in messages
that drive reactive flow setup and the firewall logic.

## How it works

**Data plane (P4).** Each switch parses Ethernet/IPv4/TCP/UDP, matches packets
against match-action tables (`t_nat_src`/`t_nat_dst`, `t_pat_out`/`t_pat_in`),
and rewrites addresses/ports in place, recomputing the IPv4 and L4 checksums in
the egress pipeline. A packet that matches no rule triggers the table's default
action — for PAT, that means sending the packet to the controller (`CPU_PORT`).

**Control plane (Python).** `controller.py` opens a P4Runtime session to each
switch, pushes the forwarding pipeline, and runs a per-switch packet-processing
loop. On a packet-in it decides whether to install a new PAT translation, apply a
configured port-forward rule, or reject the connection with a TCP RST. State can
be inspected and modified live through a small Flask REST API.

### REST API

| Method & path | Purpose |
|---|---|
| `GET /api/status` | Health check; reports connected switches. |
| `GET /api/switches` | List connected switches and their addresses. |
| `GET /api/nat/list` | Active PAT translations, read directly from the P4 table. |
| `GET /api/port-forward/list` | Configured port-forwarding rules. |
| `GET /api/port-forward/add/<internal_ip>/<internal_port>/<external_port>` | Add a port-forwarding rule at runtime. |

## Tech stack

- **P4_16** (`v1model` architecture) — the data-plane programs
- **BMv2 / Stratum** — software switches that run the compiled P4
- **Mininet** — the emulated network topology
- **P4Runtime + gRPC + Protocol Buffers** — control-plane API to the switches
- **Python 3** with **Flask** (REST API) and **Scapy** (packet construction, e.g. TCP RST)
- **Docker / docker-compose** — reproducible switch and Mininet environment
- **Make** — build the P4 programs and orchestrate the multi-process system

## Repository layout

```
.
|-- p4src/
|   |-- nat.p4              # Static 1:1 NAT data-plane program (switch s2)
|   `-- pat.p4              # Dynamic PAT/NAPT + port forwarding (switch s1)
|-- controller.py          # P4Runtime control plane + Flask REST API
|-- controller.json        # Which switches to connect to, and their P4 artifacts
|-- mininet/
|   |-- topo.py            # Mininet topology (hosts, routers, switches, links)
|   |-- stratum.py        # Stratum BMv2 switch helper
|   |-- flask_ip.py       # Tiny test HTTP server run on each host
|   `-- s1/s2-runtime.json# Per-switch runtime config
|-- proto/                 # P4Runtime protobuf definitions (vendored, Apache-2.0)
|-- util/                  # P4Runtime client libraries (vendored, Apache-2.0)
|-- docker-compose.yml     # Mininet + Stratum container
|-- Makefile               # Build / run targets
`-- docs/                  # Generated API docs for the P4 helper library
```

## Running it

The build and run flow is driven by `make`. Three terminals are convenient:

**Terminal A — build the P4 programs and start the network:**

```bash
make stop        # tear down any previous run
make p4-build    # compile nat.p4 and pat.p4 with p4c (via Docker)
make start       # bring up Mininet + Stratum switches
make mn-cli      # attach to the Mininet CLI (Ctrl-D to detach, network keeps running)
```

**Terminal B — start the control plane:**

```bash
make controller  # connects to the switches, serves the REST API on :8080
```

**Terminal C — drive traffic and inspect state.** From the Mininet CLI (Terminal
A) generate traffic, e.g. `homePC curl <server>`, then query the API:

```bash
curl localhost:8080/api/nat/list
# expose internal 192.168.0.10:80 on public port 9090:
curl localhost:8080/api/port-forward/add/192.168.0.10/80/9090
```

See the `Makefile` for the full set of targets (`make deps` pulls the required
Docker images, `make clean` removes build artifacts).

## Concepts demonstrated

This project was an end-to-end implementation of how a modern programmable
network moves and protects traffic: **data-plane programming** with P4, the
split between a programmable data plane and a software **control plane** over
P4Runtime/gRPC, **stateful network functions** (NAT vs. PAT, connection tracking,
port forwarding), **reactive flow installation** via packet-in/packet-out, and
**network security at the edge** — using NAT as a default-deny boundary and
generating TCP RSTs to reject unsolicited inbound connections.

## Licensing & attribution

Released under the **Apache License 2.0** (see [LICENSE](LICENSE)). The P4Runtime
client libraries (`util/`) and protobuf definitions (`proto/`) are derived from
the [p4lang tutorials](https://github.com/p4lang/tutorials) (Open Networking
Foundation) and retain their original headers; see [NOTICE](NOTICE) for details.
