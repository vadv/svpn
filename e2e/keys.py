"""Generate disposable credentials for this isolated Compose run: SSH for the
links, and a certificate authority with the hub's certificate for IKEv2."""

import pathlib
import subprocess

root = pathlib.Path("/keys")
root.mkdir(exist_ok=True)
for name in ("host", "client", "wrong"):
    path = root / name
    if not path.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
public_host = (root / "host.pub").read_text().split()
(root / "known_hosts").write_text(
    "172.30.77.2,172.30.77.4,172.30.77.5,172.30.88.2 " + " ".join(public_host[:2]) + "\n"
)
wrong_host = (root / "wrong.pub").read_text().split()
(root / "wrong_known_hosts").write_text("172.30.77.2 " + " ".join(wrong_host[:2]) + "\n")
# The IKEv2 server's certificate: a throwaway authority, and the hub's
# certificate carrying the name the clients know it by.
ikev2 = root / "ikev2"
ikev2.mkdir(exist_ok=True)
ext = ikev2 / "server.ext"
ext.write_text("subjectAltName = DNS:hub.test\nbasicConstraints = CA:FALSE\n")
if not (ikev2 / "server.key").exists():
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            *curve,
            "-keyout",
            str(ikev2 / "ca.key"),
            "-out",
            str(ikev2 / "ca.pem"),
            "-days",
            "30",
            "-subj",
            "/CN=svpn-test-ikev2-ca",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            *curve,
            "-keyout",
            str(ikev2 / "server.key"),
            "-out",
            str(ikev2 / "server.csr"),
            "-subj",
            "/CN=hub.test",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(ikev2 / "server.csr"),
            "-CA",
            str(ikev2 / "ca.pem"),
            "-CAkey",
            str(ikev2 / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(ikev2 / "server.pem"),
            "-days",
            "30",
            "-extfile",
            str(ext),
        ],
        check=True,
    )
    (ikev2 / "server.csr").unlink()
# The same certificate in an RSA chain, with an authority in between, as with
# Let's Encrypt. Two RSA certificates do not fit in one datagram, so the
# answer that carries them comes in fragments.
chain = ikev2 / "chain"
chain.mkdir(exist_ok=True)
(chain / "intermediate.ext").write_text(
    "basicConstraints = CA:TRUE, pathlen:0\nkeyUsage = keyCertSign, cRLSign\n"
)


def issue(name, subject, ext, issuer):
    """An RSA key, and the certificate for it signed by `issuer`."""
    key, csr, pem = (chain / f"{name}.{part}" for part in ("key", "csr", "pem"))
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(csr),
            "-subj",
            subject,
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(issuer),
            "-CAkey",
            str(issuer.with_suffix(".key")),
            "-CAcreateserial",
            "-out",
            str(pem),
            "-days",
            "30",
            "-extfile",
            str(ext),
        ],
        check=True,
    )
    csr.unlink()
    return pem


if not (chain / "server.pem").exists():
    intermediate = issue(
        "intermediate", "/CN=svpn-test-ikev2-intermediate", chain / "intermediate.ext", ikev2 / "ca.pem"
    )
    server = issue("server", "/CN=hub.test", ext, intermediate)
    (chain / "fullchain.pem").write_bytes(server.read_bytes() + intermediate.read_bytes())
(ikev2 / "dmitry.pass").write_text("secret\n")
print("Disposable keys ready; host key pinned, IKEv2 certificates issued.")
