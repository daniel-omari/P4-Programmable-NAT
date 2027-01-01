"""End-to-end checks: real traffic through both switches, with the real controller.

    make test-network
"""
import json
import time
import urllib.error
import urllib.request

API = "http://controller:8080/api"
PUBLIC = "192.168.10.2"   # the home network's public address
CLOUD = "10.10.0.32"
WEB1 = "10.20.0.2"        # web1's external address. Inside its network it's 10.0.0.2.
FAILED = []


def api(path, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data, {"Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        raw = r.read()
        return json.loads(raw.decode()) if raw else None


def get(host, address, port=8080, options=""):
    """curl from a Mininet host. Returns the server's JSON, or curl's exit code when it fails."""
    out = host.cmd(f"curl -s -m 5 {options} http://{address}:{port}/; echo \" $?\"").strip()
    body, _, code = out.rpartition(" ")
    return json.loads(body) if code == "0" else int(code)


def check(name, passed, detail=""):
    print(f"{'PASS' if passed else 'FAIL'}  {name}  {detail}", flush=True)
    if not passed:
        FAILED.append(name)


def wait_for_controller():
    for _ in range(60):
        try:
            if api("/status")["switches_connected"] == 2:
                return True
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(1)
    check("the controller connects to both switches", False)
    return False


def run_checks(net):
    if not wait_for_controller():
        return False
    pc, tablet, phone, cloud = (net.get(n) for n in ("homePC", "tablet", "phone", "cloud1"))

    r = get(pc, CLOUD)
    check("the home network shares one public IP", r != 0 and isinstance(r, dict) and r["src_ip"] == PUBLIC, r)

    # Three hosts, the same source port, the same server, all open at once.
    for h in (pc, tablet, phone):
        h.cmd(f"curl -s -m 5 --local-port 5555 http://{CLOUD}:8080/ > /tmp/{h.name}.json &")
    time.sleep(3)
    replies = []
    for h in (pc, tablet, phone):
        out = h.cmd(f"cat /tmp/{h.name}.json")
        replies.append(json.loads(out) if out.strip() else None)
    ports = {r["src_port"] for r in replies if r}
    check("hosts using the same source port get different public ports", len(ports) == 3, sorted(ports))

    took = pc.cmd(f"curl -s -o /dev/null -m 5 -w '%{{time_connect}}' http://{CLOUD}:8080/").strip()
    check("the first packet of a flow isn't lost", float(took) < 0.5, f"connected in {took}s")

    losses = [h.cmd(f"ping -c 3 -i 0.3 -W 2 {CLOUD}") for h in (pc, tablet)]
    check("ping works from two hosts", all(" 0% packet loss" in x for x in losses))

    r = get(pc, WEB1)
    check("static NAT reaches web1 by its external address",
          isinstance(r, dict) and r["server"] == "web1" and r["src_ip"] == PUBLIC, r)

    start = time.time()
    code = get(cloud, PUBLIC, 9090)
    check("an unsolicited connection is refused at once", code == 7 and time.time() - start < 2, f"curl exit {code}")
    check("an unsolicited ping gets no answer", "100% packet loss" in cloud.cmd(f"ping -c 2 -i 0.3 -W 1 {PUBLIC}"))

    api("/port-forwards", "POST", {"internal_ip": "192.168.0.10", "internal_port": 8080, "external_port": 9090})
    r = get(cloud, PUBLIC, 9090)
    check("port forwarding reaches homePC", isinstance(r, dict) and r["server"] == "homePC", r)
    api("/port-forwards/9090", "DELETE")
    check("removing the rule closes the port", get(cloud, PUBLIC, 9090) == 7)

    flows = api("/nat")
    check("the API lists translations with packet counts", bool(flows) and all(f["packets"] > 0 for f in flows), len(flows))
    pings = [f for f in flows if f["protocol"] == "icmp"]
    time.sleep(45)  # longer than the ICMP idle timeout plus one sweep
    left = api("/nat")
    check("idle flows expire", bool(pings) and not [f for f in left if f["protocol"] == "icmp"],
          f"{len(flows)} flows, {len(left)} left")

    print(f"\n{'All checks passed' if not FAILED else 'Failed: ' + ', '.join(FAILED)}", flush=True)
    return not FAILED
