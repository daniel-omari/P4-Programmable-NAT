# P4 NAT/PAT Implementation

## Overview

Implementation of Network Address Translation (NAT) and Port Address Translation (PAT) using P4_16 on BMv2 switches, managed by a Python P4Runtime controller with REST API.

**Components:**
- `nat.p4` - Basic NAT (Task 1) on switch s2
- `pat.p4` - PAT + Port Forwarding (Task 2 & 3) on switch s1
- `controller.py` - Python controller with Flask REST API
- `s1-runtime.json`, `s2-runtime.json` - Runtime configurations
- `controller.json` - Switch connection configuration

---

## How to Run

### 1. Build and Start
```bash
make p4-build
make start
```

### 2. Start Controller (in dev container terminal)
```bash
make controller
```

### 3. Open Mininet CLI (separate terminal)
```bash
make mn-cli
```

---

## Implementation Notes

### Task 1: Basic NAT (Switch s2)
- **Approach:** Static table-based translation using two exact-match tables (`t_nat_src`, `t_nat_dst`)
- **Mapping:** 10.0.0.0/16 ↔ 10.20.0.0/16 (keeps host part unchanged)
- **Population:** Tables populated at startup in `NATController.configure()`
- **Efficiency:** All translation in data plane via table lookups (no controller involvement)

### Task 2: PAT (Switch s1)
- **Approach:** Reactive flow-based translation using ternary-match tables (`t_pat_out`, `t_pat_in`)
- **Flow installation:** Controller receives PacketIn on first packet, installs bidirectional rules
- **Port mapping:** 1-to-1 (source port preserved)
- **Stateful:** Per-flow rules track active connections
- **Security:** Unsolicited inbound packets dropped or rejected with TCP RST

### Task 3: Port Forwarding & API
- **Port forwarding:** Uses same PAT tables with `pat_rewrite_dst_port` action
- **Rule installation:** Reactive (installed when first packet arrives)
- **TCP RST:** Implemented in `PATController.send_tcp_rst()` for refused connections
- **API compliance:** Both `/api/nat/list` and `/api/port-forward/list` read directly from P4 tables using `read_table()` method, not controller variables (as required by spec)

---

## REST API Endpoints

```bash
# Status check
curl http://localhost:8080/api/status

# List active PAT translations (reads from P4 t_pat_out table)
curl http://localhost:8080/api/nat/list

# List port forwarding rules (reads from P4 t_pat_in table)
curl http://localhost:8080/api/port-forward/list

# Add port forwarding rule
curl "http://localhost:8080/api/port-forward/add/192.168.0.10/8080/80"
```

---

## Testing Examples

### Task 1: Basic NAT
```bash
mininet> homePC ping -c 4 10.20.0.2
mininet> homePC curl http://10.20.0.2:8080
mininet> homePC iperf3 -c 10.20.0.2 -t 5
```

### Task 2: PAT
```bash
mininet> homePC curl http://10.10.0.32:8080
mininet> tablet curl http://10.10.0.32:8080
mininet> phone curl http://10.10.0.32:8080
```

### Task 3: Port Forwarding
```bash
# Add rule via API (in Docker terminal)
curl "http://localhost:8080/api/port-forward/add/192.168.0.10/8080/80"

# Test from external host (in Mininet CLI)
mininet> cloud1 curl http://192.168.10.2:80
```

---

## Design Decisions

1. **NAT: Static vs Dynamic** - Used static table population for predictable mappings and maximum efficiency
2. **PAT: Reactive vs Proactive** - Reactive flow installation minimizes controller overhead and table space
3. **Port Forwarding: Table Reuse** - Leveraged existing PAT tables with additional action, avoiding code duplication
4. **API: Table vs Variables** - API endpoints read from P4 tables to comply with spec requirement

---

## Known Limitations

- **UDP iperf3:** May timeout due to control protocol requirements (basic UDP connectivity works via `nc -u`)
- **Port collision:** If two hosts use identical source ports to same destination, second overwrites first (very low probability)
- **Flow timeout:** No automatic cleanup of stale flow entries

---
