# SVPN

SVPN is a VPN client and VPN server in one executable. The client starts the
server on a VPS over SSH for the session: no daemon, systemd service or
separate configuration on the VPS.

## How it works

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 280}}}%%
flowchart TD
    app["🖥️ Application"] --> tun["Client TUN<br/>10.77.0.2"]
    tun --> rules("📋 Sticky rules —<br/>ordered as written,<br/>first match wins")
    rules -->|"a name from a rule<br/>git.example.com"| vps1["🖥️ VPS-1 · NL<br/>🎯 pinned by the rule<br/>🕵️ looks like ssh"]
    rules -->|"a country from a rule<br/>RU"| local2["🏠 via = local<br/>outside the VPN"]
    local2 --> home["🌍 home IP is visible"]
    rules -->|"everything else"| fb["🎲 fallback_sticky:<br/>balance or sticky-asn —<br/>networks by VPS weights"]
    fb -->|"≈3/4 of networks"| vps1
    fb -->|"≈1/4 of networks"| vps2["🖥️ VPS-2 · DE<br/>🕵️ looks like mosh"]
    vps1 --> net1["🌍 VPS-1 IP is visible"]
    vps2 --> net2["🌍 VPS-2 IP is visible"]
    vps1 -.->|"if VPS-1 dies, its groups<br/>move to VPS-2 and stay<br/>when it comes back"| vps2
    classDef rules fill:#f3e5f5,stroke:#8e24aa,stroke-width:2px,color:#4a148c
    classDef local fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    classDef fb fill:#fff8e1,stroke:#f9a825,color:#5d4037
    classDef vpn fill:#e3f2fd,stroke:#1e88e5,color:#0d47a1
    classDef edge fill:#eceff1,stroke:#546e7a,color:#263238
    class rules rules
    class local2,home local
    class fb fb
    class vps1,vps2 vpn
    class net1,net2 edge
```

The diagram's three branches are literally the config: `sticky` rules are
checked top to bottom, the first match deciding where the address goes.
Replace the domains, countries and addresses with your own:

```hcl
sticky "work" {
  names = ["git.example.com", "ci.example.com"]
  via   = ["nl"]        # pinned to one VPS
  every = "5m"          # names re-resolve on their own
}

sticky "ru" {
  countries = ["RU"]
  via       = local     // directly from this machine: the site sees your home IP
}

sticky "home" {
  ips = ["192.168.0.0/24"]
  via       = local     // directly from this machine: into the home network
}

// the diagram's third branch — whatever the rules did not catch:
fallback_sticky {
  strategy = "sticky-asn"   // or "balance": networks by VPS weights,
}                           // sticky-asn keeps each on one server
```

When a VPS dies its groups move to the next one in `via` and stay there
when it returns — the external IP never flips back. `sticky-asn` pins every
destination network to one VPS so a service sees a stable IP. Tunnel
traffic is disguised: the client itself picks what to look like on the
channel and switches to TCP when UDP is blocked.

`via = local` works both ways. For public internet addresses it is the way
outside the VPN: the site sees your home IP. For a connected local network
it is direct access to it: the address has to be in a `sticky` block with
`via = local` (for example `ips = ["192.168.0.0/24"]`), and the interface is
then chosen by the route to that address — the longest mask in the routing
table wins, the TUN is left out. This way `192.168.0.10` leaves through
`br-lan` instead of the VPN exit. A subnet that no such block names is
ordinary traffic and follows the exit rules.

## Quick start

You need a Linux client and one Linux VPS with root SSH. The client needs TUN,
`iproute2` and `nftables`. On the VPS allow SSH, TCP `41020` and UDP
`60000–60009`.

### 1. Install SVPN on the client

```bash
VERSION=1.10.0
curl -fLO "https://github.com/vadv/svpn/releases/download/v${VERSION}/svpn-${VERSION}-linux-x86_64-gnu.tar.gz"
tar -xzf "svpn-${VERSION}-linux-x86_64-gnu.tar.gz"
sudo install -m 755 svpn /usr/local/bin/svpn
svpn --version
```

For aarch64 use the `linux-aarch64-gnu` archive.

### 2. Check SSH to the VPS

```bash
ssh -i /full/path/to/key root@203.0.113.10
```

If the key is passphrase-protected, load it into `ssh-agent` first. Instead of
root you can use a regular user with passwordless `sudo -n`.

### 3. Prepare the VPS

```bash
sudo svpn setup --server 203.0.113.10 --ssh-user root --ssh-identity /full/path/to/key
```

The command downloads the SVPN release on the VPS itself, installs the binary
and verifies the installation. Debian/Ubuntu (apt) and Rocky/CentOS Stream
(dnf) on x86_64 and aarch64 are supported.

In auto mode the embedded `scripts/client-up`, `scripts/client-down`,
`scripts/server-up` and `scripts/server-down` from the current binary run.
You can inspect their exact text before starting:

```bash
svpn example client-up
svpn example client-down
svpn example server-up
svpn example server-down
```

To override, save the output, edit the file and point to it in the config —
see [ADVANCED.en.md](ADVANCED.en.md).

### 4. Start

```bash
sudo -E svpn --server 203.0.113.10 --ssh-user root --ssh-identity /full/path/to/key
```

Stop with `Ctrl-C`. For systemd autostart see [ADVANCED.en.md](ADVANCED.en.md).

### 5. Verify

```bash
curl -4 https://ifconfig.me   # should print your VPS IP
ping -c1 1.1.1.1
```

If `ifconfig.me` shows the VPS IP, traffic goes through the tunnel.

### Several VPSs — no harder than one

One `server` block per server, shared SSH settings on top. The config is HCL:

```hcl
# vpn.hcl
ssh {
  user     = "root"
  identity = "/full/path/to/key"
}

server "nl" {
  address = "203.0.113.10"
}

server "de" {
  address = "198.51.100.20"
}
```

```bash
sudo svpn setup --config vpn.hcl      # provision both VPSs
sudo -E svpn multi --config vpn.hcl   # run
```

`sticky` rules referencing these labels (`"nl"`, `"de"`) go into the same
config — the example from the diagram above is ready to paste. Traffic
matched by no block is distributed across the servers by weights (equal by
default); a failing VPS moves over to the rest. Details in
[ADVANCED.en.md](ADVANCED.en.md).

## Country and ASN databases — only for sticky modes

You do not need databases for a plain VPN. They are needed to pin exits by
country or ASN (sticky blocks in ADVANCED). SVPN downloads and updates them
by itself — enable `auto_job_update` in the database blocks and restart:

```hcl
geo     { db = "/etc/svpn/asn.csv";     auto_job_update = true }
country { db = "/etc/svpn/country.csv"; auto_job_update = true }
```

Startup does not wait for the database: when it is missing, the VPN starts
degraded (the `balance` fallback), the job fetches the file in the
background and the sticky modes activate live, without a restart. Manual
check: `svpn job run geo-update --config vpn.hcl` (the exit code is the
job's). For your own mirror or schedule, `svpn example job-geo-update`
prints the same job block as a starting point (paste it AND turn
`auto_job_update` off, or the labels collide).

Once by hand (when jobs are not wanted):

```bash
sudo install -d -m 700 /etc/svpn
YEAR_MONTH=$(date -u +%Y-%m)

curl -fL "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.csv" -o /tmp/country.csv
sudo install -m 600 /tmp/country.csv /etc/svpn/country.csv

curl -fL "https://download.db-ip.com/free/dbip-asn-lite-${YEAR_MONTH}.csv.gz" -o /tmp/asn.csv.gz
gzip -dc /tmp/asn.csv.gz | sudo tee /etc/svpn/asn.csv >/dev/null
sudo chmod 600 /etc/svpn/country.csv /etc/svpn/asn.csv
```

Country DB (server-country from [ip-location-db](https://github.com/sapics/ip-location-db),
published daily) answers “which country is this address”, ASN DB answers “which
network is it”. Enabling the modes is covered in ADVANCED.

## Web dashboard

The dashboard opens with three views of traffic: which VPN server or local exit carried it, which destination network (ASN) owns it, and which IP used it. Switch between volume since start and current throughput, rank by received or sent bytes, and select a name to inspect its current flows. Completed connections still count until the client restarts; by default no history is written to disk. The traffic chart, rules, servers and diagnostics follow. The read-only panel listens on loopback and loads no external assets:

```bash
sudo -E svpn --server 203.0.113.10 --web-listen 127.0.0.1:8080
```

With a config, put `dashboard { listen = "127.0.0.1:8080" }` in `vpn.hcl`
and run `svpn multi --config vpn.hcl`: `--config` cannot be combined with
client flags. Details — in [ADVANCED.en.md](ADVANCED.en.md).

The Traffic chart shows the last five minutes and the history alike. The block
`stats { db = "/var/lib/svpn/stats.sqlite" }` (the flag `--stats-db` without a
config) keeps the same traffic in SQLite on the client: a minute for a day, an
hour for a week, a day for a month, about 2 MB a month. The same chart shows it
by server, sticky rule and destination network with the organization's
name — over an hour, a day, a week, a month, yesterday or any window you pick.
A database error never touches the VPN.

On a router, look through an SSH tunnel: `ssh -L 8080:127.0.0.1:8080 root@router`, then open `http://127.0.0.1:8080/`.

## Next steps

Everything beyond the quick-start pair of servers is covered in
[ADVANCED.en.md](ADVANCED.en.md):

- `sticky` blocks: pinning exits by DNS names, IPs, ASNs and countries;
- `via = local` — sending selected addresses outside the VPN, and reaching
  the local network;
- `fallback_sticky` — how the pool serves the remaining traffic;
- `dns { mode = "exit" }` — resolving DNS at the exit the traffic will use;
- `telegram_proxy` — accepting Telegram's MTProto connections with Fake TLS;
- `ikev2` — an IKEv2 VPN server for phones and computers;
- Country and ASN databases and their background auto-update
  (`auto_job_update`);
- hooks and environment variables;
- transport: mimic, TCP fallback, UDP port range;
- systemd and readiness checks;
- `svpn setup` details: environments, fallback, downgrade, statuses.

## Build

```bash
cargo build --release --target x86_64-unknown-linux-gnu
cargo test --workspace
```

Checks before a pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
uvx ruff@0.14.3 check
uvx ruff@0.14.3 format --check
python3 e2e/test_artifacts.py
python3 e2e/test_groups.py
python3 e2e/test_package.py
node --test e2e/test_dashboard.mjs
```

See [tests/README.md](tests/README.md) for the full check map, network groups
and artifacts. Run E2E groups one at a time: `e2e/run.sh bootstrap`,
`e2e/run.sh --matrix udp`.

## More information

- [ADVANCED.en.md](ADVANCED.en.md) — advanced configuration.
- [CHANGELOG](CHANGELOG.md) — version history.
- [Russian README](README.md).
- [tests/README.md](tests/README.md) — tests, Docker Compose and E2E artifacts.
- `svpn --help` — command reference.
