"""A phone with the VPN client built in: strongSwan's IKEv2 client, behind a
small TCP agent that the test container drives. The hub is SVPN_TEST_HUB.

One JSON object per line goes both ways over TCP 9100:
    {"op": "connect", "user": "dmitry", "password": "secret",
     "ike": "aes256-sha256-modp2048", "esp": "aes256-sha256"}
    {"op": "status"} | {"op": "ping", "ip": "...", "count": 3} |
    {"op": "tcp", "ip": "...", "port": 9000} | {"op": "udp", "ip": "...", "port": 9000,
     "text": "hello"} | {"op": "disconnect"} | {"op": "log"}
"""

import json
import os
import pathlib
import signal
import socket
import socketserver
import subprocess
import time

HUB = os.environ.get("SVPN_TEST_HUB", "172.30.77.3")
SERVER_ID = "hub.test"
# The suites the Apple and Android clients offer by default, and the others
# the server takes.
DEFAULT_IKE = "aes256-sha256-modp2048"
DEFAULT_ESP = "aes256-sha256"
CONFIG = pathlib.Path("/etc/swanctl/conf.d/phone.conf")
LOG = pathlib.Path("/tmp/charon.log")
TARGET = "172.30.77.4"


def run(*args, timeout=60):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def start_charon():
    """charon with its journal in a file, flushed line by line."""
    ca = pathlib.Path("/etc/swanctl/x509ca")
    ca.mkdir(parents=True, exist_ok=True)
    (ca / "hub-ca.pem").write_bytes(pathlib.Path("/keys/ikev2/ca.pem").read_bytes())
    pathlib.Path("/etc/strongswan.d/zz-phone.conf").write_text(
        "charon {\n"
        # Leave the hub's liveness probes visible instead of masking them.
        "   keep_alive = 0s\n"
        "   filelog {\n"
        "      phone {\n"
        f"         path = {LOG}\n"
        "         ike = 1\n"
        "         enc = 1\n"
        "         cfg = 1\n"
        "         knl = 1\n"
        "         chd = 1\n"
        "         default = -1\n"
        "         flush_line = yes\n"
        "      }\n"
        "   }\n"
        "}\n"
    )
    LOG.write_text("")
    subprocess.Popen(["/usr/lib/ipsec/charon"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 10
    while not pathlib.Path("/var/run/charon.vici").exists():
        if time.monotonic() > deadline:
            raise SystemExit("charon did not start")
        time.sleep(0.1)


def stop_charon():
    """End charon: its pid file goes when it has exited."""
    pid_file = pathlib.Path("/var/run/charon.pid")
    if pid_file.exists():
        os.kill(int(pid_file.read_text()), signal.SIGTERM)
    deadline = time.monotonic() + 5
    while pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    pid_file.unlink(missing_ok=True)
    pathlib.Path("/var/run/charon.vici").unlink(missing_ok=True)


def restart_charon():
    """A fresh charon, without any tunnel or route: what a phone that was
    switched off and on looks like."""
    stop_charon()
    start_charon()


def write_config(user, password, ike, esp, remote_ts):
    CONFIG.write_text(
        "connections {\n"
        "   phone {\n"
        "      version = 2\n"
        "      encap = yes\n"
        f"      remote_addrs = {HUB}\n"
        f"      proposals = {ike}\n"
        "      vips = 0.0.0.0\n"
        "      local {\n"
        "         auth = eap\n"
        # The IKE identity is not the user name: the server must look the
        # user up by the EAP identity only.
        '         id = "anonymous"\n'
        f'         eap_id = "{user}"\n'
        "      }\n"
        "      remote {\n"
        "         auth = pubkey\n"
        f'         id = "{SERVER_ID}"\n'
        "         cacerts = hub-ca.pem\n"
        "      }\n"
        "      children {\n"
        "         all {\n"
        f"            esp_proposals = {esp}\n"
        "            local_ts = dynamic\n"
        # Only selected destinations go into the tunnel: the hub itself and
        # other containers stay on the network they share with this one.
        f"            remote_ts = {remote_ts}\n"
        "         }\n"
        "      }\n"
        "   }\n"
        "}\n"
        "secrets {\n"
        "   eap-user {\n"
        f'      id = "{user}"\n'
        "      type = eap\n"
        f'      secret = "{password}"\n'
        "   }\n"
        "}\n"
    )


def connect(op):
    """Bring the tunnel up; say whether the CHILD SA was established."""
    restart_charon()
    write_config(
        op.get("user", "dmitry"),
        op.get("password", "secret"),
        op.get("ike", DEFAULT_IKE),
        op.get("esp", DEFAULT_ESP),
        op.get("remote_ts", f"{TARGET}/32"),
    )
    LOG.write_text("")
    loaded = run("swanctl", "--load-all")
    run("swanctl", "--initiate", "--child", "all", "--timeout", "20")
    journal = LOG.read_text()
    return {
        "established": "CHILD_SA all{" in journal and "established" in journal,
        "refused": "received EAP_FAILURE" in journal or "no acceptable" in journal,
        "loaded": loaded.stderr.strip().splitlines()[-1:] or loaded.stdout.strip().splitlines()[-1:],
        "fragments": [line.strip() for line in journal.splitlines() if "fragment" in line.lower()],
        "dns": [line.strip() for line in journal.splitlines() if "DNS server" in line],
        "journal": journal.strip().splitlines()[-25:],
    }


def tcp_banner(ip, port):
    """What the target's echo server says first: the address it sees."""
    with socket.create_connection((ip, port), timeout=10) as stream:
        stream.settimeout(10)
        return stream.recv(64).decode().strip()


def udp_echo(ip, port, text):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        sock.sendto(text.encode(), (ip, port))
        data, peer = sock.recvfrom(4096)
    return {"reply": data.decode(), "peer": list(peer)}


def status(_op):
    return {"sas": run("swanctl", "--list-sas").stdout}


def ping(op):
    count = int(op.get("count", 3))
    return {"out": run("ping", "-c", str(count), "-W", "3", op["ip"], timeout=10 + 4 * count).stdout}


def tcp(op):
    return {"banner": tcp_banner(op["ip"], int(op["port"]))}


def udp(op):
    return udp_echo(op["ip"], int(op["port"]), op.get("text", "hello"))


def rekey(_op):
    """Rekey the IKE SA and report the actual exchange journal."""
    result = run("swanctl", "--rekey", "--ike", "phone", timeout=30)
    return {
        "returncode": result.returncode,
        "out": (result.stdout + result.stderr).strip(),
        "journal": LOG.read_text().strip().splitlines()[-60:],
    }


def disconnect(_op):
    """The phone drops its tunnel with a DELETE, as switching VPN off does.
    A server that does not answer is not waited for."""
    try:
        run("swanctl", "--terminate", "--ike", "phone", timeout=20)
        terminated = True
    except subprocess.TimeoutExpired:
        terminated = False
    restart_charon()
    return {"terminated": terminated}


def log(_op):
    return {"journal": LOG.read_text().strip().splitlines()[-60:]}


OPS = {
    "connect": connect,
    "status": status,
    "ping": ping,
    "tcp": tcp,
    "udp": udp,
    "disconnect": disconnect,
    "rekey": rekey,
    "log": log,
}


class Agent(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            op = json.loads(line)
            try:
                result = OPS[op["op"]](op)
            except Exception as error:  # noqa: BLE001 - reported to the tester as it is
                result = {"error": f"{type(error).__name__}: {error}"}
            self.wfile.write(json.dumps(result).encode() + b"\n")


def main():
    start_charon()
    server = socketserver.ThreadingTCPServer(("0.0.0.0", 9100), Agent)
    server.daemon_threads = True
    print(f"phone ready: strongSwan client for {HUB}, agent on 9100", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
