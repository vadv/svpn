"""IKEv2 group: the hub as the VPN server of a phone.

The phone is a separate container with strongSwan's IKEv2 client, the way
the client built into a phone behaves. It authenticates with a name and a
password (EAP-MSCHAPv2), checks the hub's certificate, and gets an address
of the hub's clients network. Its traffic to the target crosses the hub and
the exit like the host's own, and the answers come back into the tunnel.
"""

import json
import pathlib
import socket

from _lib import cleanup_verified, session, until
from suite_sticky_asn import enable_target_masquerade

PHONE = "172.30.77.9"
TARGET = "172.30.77.4"
LAN_TARGET = "172.30.88.10"
LAN_NETWORK = "172.30.88.0/24"
LAN_ROUTER = "172.30.88.2"
EXIT = "172.30.77.2"
CONFIG = pathlib.Path("/tmp/e2e-ikev2.hcl")
CLIENTS = "10.78.0.0/24"


def hub_config(chain=False, dns=("172.30.77.7",), lan=False):
    """The hub with the IKEv2 server; `chain` gives it the RSA certificate
    chain instead of the single certificate, `dns` the resolvers it hands out."""
    cert, key = (
        ("/keys/ikev2/chain/fullchain.pem", "/keys/ikev2/chain/server.key")
        if chain
        else ("/keys/ikev2/server.pem", "/keys/ikev2/server.key")
    )
    lan_rule = f'sticky "lan" {{\n  ips = ["{LAN_NETWORK}"]\n  via = local\n}}\n' if lan else ""
    CONFIG.write_text(
        'ssh {\n  user = "root"\n  identity = "/keys/client"\n}\n'
        'log_level = "info"\n'
        'tunnel {\n  peer_name = "svpn0"\n  name = "svpn0"\n}\n'
        'transport {\n  stats = "1s"\n}\n'
        f'server "s1" {{\n  address = "{EXIT}"\n}}\n' + lan_rule + "ikev2 {\n"
        '  identity = "hub.test"\n'
        f'  cert_file = "{cert}"\n'
        f'  key_file = "{key}"\n'
        f'  clients = "{CLIENTS}"\n'
        f"  dns = [{', '.join(json.dumps(server) for server in dns)}]\n"
        '  user "dmitry" {\n    password_file = "/keys/ikev2/dmitry.pass"\n  }\n'
        "}\n"
    )
    return ["svpn", "multi", "--config", str(CONFIG)]


def phone(**op):
    """One command for the phone's agent, and its answer."""
    with socket.create_connection((PHONE, 9100), timeout=5) as stream:
        stream.settimeout(90)
        stream.sendall(json.dumps(op).encode() + b"\n")
        line = b""
        while not line.endswith(b"\n"):
            chunk = stream.recv(65536)
            assert chunk, "the phone agent closed the connection"
            line += chunk
    answer = json.loads(line)
    assert "error" not in answer, (op, answer)
    return answer


def connect(password="secret", **suites):
    return phone(op="connect", user="dmitry", password=password, **suites)


def connected(**suites):
    answer = connect(**suites)
    assert answer["established"], answer
    return answer


def traffic(destination=TARGET, seen=EXIT):
    """A ping, a TCP connection and a UDP datagram, all to the destination."""
    ping = phone(op="ping", ip=destination, count=3)["out"]
    assert "3 packets transmitted, 3 received, 0% packet loss" in ping, ping
    # The target's echo server names the source address it sees.
    banner = phone(op="tcp", ip=destination, port=9000)["banner"]
    assert banner == seen, banner
    echo = phone(op="udp", ip=destination, port=9000, text="through the tunnel")
    assert echo == {"reply": "through the tunnel", "peer": [destination, 9000]}, echo


def report(path):
    """The last IKEv2 line of the hub's report, field by field: clients,
    addresses, connected, refused, in and out (packets)."""
    line = [line for line in path.read_text().splitlines() if line.startswith("ikev2: clients ")][-1]
    words = line.replace("|", " ").split()
    return {
        name: int(value)
        for name, value in zip(words[1:], words[2:])
        if name in ("clients", "addresses", "connected", "refused", "in", "out")
    }


def test_ikev2_phone_traffic_crosses_the_hub_with_the_default_suite():
    enable_target_masquerade()
    with session("ikev2-default", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        # AES-256-CBC with SHA2-256 and MODP-2048: what Apple and Android offer.
        connected()
        traffic()
    cleanup_verified(process)
    print("PASS ikev2: a phone's traffic crosses the hub with the default suite")


def test_ikev2_gcm_and_ecp256_suites_connect():
    enable_target_masquerade()
    with session("ikev2-suites", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        for ike, esp in (
            ("aes256gcm16-sha256-modp2048", "aes256gcm16"),
            ("aes256gcm16-sha256-ecp256", "aes256gcm16"),
            ("aes128-sha256-modp2048", "aes128-sha256"),
        ):
            connected(ike=ike, esp=esp)
            traffic()
            phone(op="disconnect")
    cleanup_verified(process)
    print("PASS ikev2: the GCM, ECP-256 and AES-128 suites connect as well")


def test_ikev2_an_rsa_chain_comes_in_fragments():
    enable_target_masquerade()
    with session("ikev2-chain", args=hub_config(chain=True), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        # Two RSA certificates do not fit in one datagram: the answer came
        # as fragments, and the phone joined them and went on.
        answer = connected()
        assert any("fragment #" in line for line in answer["fragments"]), answer
        traffic()
    cleanup_verified(process)
    print("PASS ikev2: an RSA certificate chain comes in fragments")


def test_ikev2_every_dns_server_reaches_the_phone():
    servers = ("172.30.77.7", "172.30.77.4")
    with session("ikev2-dns", args=hub_config(dns=servers), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        answer = connected()
        installed = " ".join(answer["dns"])
        assert all(server in installed for server in servers), answer
    cleanup_verified(process)
    print("PASS ikev2: every DNS server of the configuration reaches the phone")


def test_ikev2_wrong_password_is_refused():
    with session("ikev2-refused", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        answer = connect(password="wrong")
        assert not answer["established"], answer
        assert answer["refused"], answer
        until(
            lambda: "ikev2: clients 0 | addresses 0 | connected 0 | refused 1" in path.read_text(),
            seconds=10,
        )
        # Nothing is carried for a client that was refused: the target sees
        # the phone itself, not the exit.
        banner = phone(op="tcp", ip=TARGET, port=9000)["banner"]
        assert banner == PHONE, banner
    cleanup_verified(process)
    print("PASS ikev2: a wrong password is refused and the address goes free")


def test_ikev2_stats_line_counts_the_client():
    enable_target_masquerade()
    with session("ikev2-stats", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        connected()
        until(
            lambda: "ikev2: clients 1 | addresses 1 | connected 1 | refused 0" in path.read_text(),
            seconds=10,
        )
        phone(op="tcp", ip=TARGET, port=9000)
        until(lambda: report(path)["in"] > 0 and report(path)["out"] > 0, seconds=10)
        # The phone switches its VPN off: a DELETE, answered at once.
        assert phone(op="disconnect")["terminated"]
        until(lambda: "disconnected from" in path.read_text(), seconds=10)
        until(
            lambda: "ikev2: clients 0 | addresses 0 | connected 1" in path.read_text(),
            seconds=10,
        )
    cleanup_verified(process)
    print("PASS ikev2: the stats line counts the client, its packets and its leaving")


def test_ikev2_ike_sa_rekey_keeps_traffic():
    enable_target_masquerade()
    with session("ikev2-rekey", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        connected()
        answer = phone(op="rekey")
        assert answer["returncode"] == 0, answer
        assert any("rekey" in line.lower() for line in answer["journal"]), answer
        traffic()
    cleanup_verified(process)
    print("PASS ikev2: IKE SA rekey keeps the phone's traffic")


def test_ikev2_idle_client_answers_liveness_with_message_id_zero():
    enable_target_masquerade()
    with session("ikev2-liveness", args=hub_config(), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        connected()

        def probe_answered():
            journal = phone(op="log")["journal"]
            request = any("informational request 0" in line.lower() for line in journal)
            response = any("informational response 0" in line.lower() for line in journal)
            return request and response

        until(probe_answered, seconds=75)
        traffic()
        assert "no answer to liveness probes" not in path.read_text()
    cleanup_verified(process)
    print("PASS ikev2: an idle phone answers the liveness probe with message ID zero")


def test_ikev2_client_reaches_lan_and_keeps_exit_rules():
    enable_target_masquerade()
    with session("ikev2-lan", args=hub_config(lan=True), ready_timeout=20) as (process, path):
        until(lambda: "ikev2: udp 500 and 4500" in path.read_text(), seconds=10)
        connected(remote_ts=f"{TARGET}/32, {LAN_NETWORK}")
        # Ordinary traffic still crosses the VPN exit.
        traffic()
        # The connected /24 uses the second, LAN interface of the hub.
        traffic(destination=LAN_TARGET, seen=LAN_ROUTER)
    cleanup_verified(process)
    print("PASS ikev2: a phone reaches LAN while ordinary traffic keeps the VPN exit")


TESTS = [
    (
        "test_ikev2_phone_traffic_crosses_the_hub_with_the_default_suite",
        test_ikev2_phone_traffic_crosses_the_hub_with_the_default_suite,
    ),
    ("test_ikev2_gcm_and_ecp256_suites_connect", test_ikev2_gcm_and_ecp256_suites_connect),
    ("test_ikev2_an_rsa_chain_comes_in_fragments", test_ikev2_an_rsa_chain_comes_in_fragments),
    ("test_ikev2_every_dns_server_reaches_the_phone", test_ikev2_every_dns_server_reaches_the_phone),
    ("test_ikev2_wrong_password_is_refused", test_ikev2_wrong_password_is_refused),
    ("test_ikev2_stats_line_counts_the_client", test_ikev2_stats_line_counts_the_client),
    ("test_ikev2_ike_sa_rekey_keeps_traffic", test_ikev2_ike_sa_rekey_keeps_traffic),
    (
        "test_ikev2_idle_client_answers_liveness_with_message_id_zero",
        test_ikev2_idle_client_answers_liveness_with_message_id_zero,
    ),
    (
        "test_ikev2_client_reaches_lan_and_keeps_exit_rules",
        test_ikev2_client_reaches_lan_and_keeps_exit_rules,
    ),
]
