# SVPN: advanced configuration

The basic single-server setup is described in [README.en.md](README.en.md).
This file covers several VPSs, the sticky policy, GeoIP databases, hooks,
transport, systemd and `svpn setup` details. The configuration file is HCL.

## Several VPSs and sticky

A complete example: two VPSs, `sticky` blocks by names, countries and ASN,
a local egress for RU/BY and weight-based distribution. Replace the server
addresses and the key path.

```hcl
# vpn.hcl
ssh {
  user       = "root"
  identity   = "/full/path/to/key"
  port       = 22
  remote_bin = "/usr/local/bin/svpn"
}

transport {
  mimic      = ["ssh"]
  tcp_port   = 41020  # fixed TCP fallback; required with mimic = ["ssh"] and no UDP
  udp_ports  = "60000-60009"
}

geo {
  db = "/etc/svpn/asn.csv"         # for asn selectors and strategy = "sticky-asn"
}

country {
  db = "/etc/svpn/country.csv"     # for countries selectors
}

fallback_sticky {
  strategy = "sticky-asn"          # how the pool serves traffic outside sticky blocks
  state    = "/etc/svpn/exits.json"
}

server "nl" {
  address = "203.0.113.10"
  weight  = 3
}

server "de" {
  address = "198.51.100.20"
  weight  = 1
}

# Block order = priority: first match wins.
sticky "claude" {
  names = ["claude.ai", "anthropic.com"]
  via   = ["nl"]                   # one element = a hard pin
  every = "5m"                     # name re-resolve (min 5s, default 300s)
}

sticky "eu" {
  countries = ["NL", "DE"]
  via       = ["de", "nl"]         # rendezvous: stable + failover
}

sticky "home" {
  countries = ["RU", "BY"]
  via       = local                # local egress, outside the VPN
}
```

## How the path is selected

Routing is exactly two mechanisms:

1. **sticky blocks** — ordered first-match: the destination address is checked
   against the blocks top to bottom; the first match wins. On a match:
   - `via = ["…"]` — the whole group is pinned to one server from the list
     (rendezvous by weights; a server failure moves the group to the next one,
     and recovery does not move it back — no snap-back);
   - `via = local` — packets leave through the local SVPN server and the
     physical uplink (the site sees your home IP). No databases are needed
     when the selector is `names` or `ips`.
2. **fallback_sticky** — traffic matched by no block: `balance` (weighted per
   flow) or `sticky-asn` (ASN groups with a stable owner; requires `geo.db`).

| Destination from the example | Path |
|---|---|
| IPs that claude.ai / anthropic.com resolve to | Always via `nl` |
| NL and DE addresses | One owner from `de`+`nl`, failover between them |
| RU and BY addresses | Local egress, outside the VPN |
| Everything else | `sticky-asn`: an ASN group → one owner from the whole pool |

`weight` is the share of groups a server owns: weights 3 and 1 give a rough
3:1 distribution. Weights affect owner selection, not individual packets.

### `via = local`: how the local egress works

No second TUN is created. The local egress is a proxy inside `serve`: TCP
and UDP flows are terminated by a userspace stack, ICMP echo by raw sockets
on the required interfaces (the identifier is rewritten to a proxy-id).
Outbound sockets are bound with `SO_BINDTODEVICE` to the interface selected
by the most specific destination route in `/proc/net/route`: a connected LAN
uses its own interface, everything else uses the default-route WAN, and the
TUN is excluded. No NAT or nftables on the client. Server hooks on the VPSs
keep working as before.

Accepted decisions:

- IPv4 only; ICMP is limited to echo (type 3/11/12 errors are not translated);
- simultaneous TCP/UDP/ping flow limits: exceeding one drops the packet with
  a counter; a TCP admission failure closes the flow with a `Closed` event,
  a failed connect or a broken relay returns an RST to the client;
- UDP and ping accept a reply from any address of the host (weak host);
- production is Linux (`SO_BINDTODEVICE`, raw socket); without a WAN device
  (the test entry point) egress flows are dropped.

### Selectors and the resolver

- Exactly one selector per block: `names`, `countries`, `ips` or `asn` — all
  lists; the group is the union of the elements.
- `names`: SVPN itself resolves the names with the system resolver
  episodically — the first resolve happens at startup, then every `every`.
  Until the first resolve the addresses follow the fallback. An IP missing
  from two consecutive resolves leaves the group (protection against CDN
  re-leasing). A resolve error keeps the previous IP set.
- `ips`: exact addresses and CIDRs; CIDR host bits must be zero.
- `countries` requires `country.db`; `asn` and `strategy = "sticky-asn"`
  require `geo.db`.
- The same selector in two blocks is an error: the second would be dead
  config.

Owners of sticky groups and ASN groups persist in one `state` file and
survive restarts: a restart during an outage does not snap groups back.

## DNS from the exit

By default SVPN does not handle DNS. The client asks its own resolver and gets
an address, and SVPN only picks the exit for that address. This is why a CDN or
a geo-restricted service may give the client addresses for the resolver's
country instead of the exit's.

To resolve DNS at the exit, add the block:

```hcl
dns {
  mode  = "exit"
  local = ["77.88.8.8"]   # optional
}
```

Update `svpn` on every server before you turn this on: an older server closes
the connection when the client sends it a DNS query.

What happens to a query:

1. The client sends a DNS query (UDP, port 53) into the tunnel. SVPN
   intercepts it and answers on behalf of the resolver the client asked for.
2. For a name listed in a `names` sticky block, SVPN sends the query through
   that block's exit. For any other name it uses the default exit. The first
   query for a new name always goes through the VPN, never through the
   provider.
3. When the answer arrives, SVPN checks which exit will carry the traffic to
   the first address in it. If that is a different exit, SVPN repeats the
   query through that exit and gives the client the second answer.
4. The answer is cached. Until its TTL runs out, SVPN answers repeated queries
   for the same name itself.

Where names are resolved:

| Exit | Resolved by |
| --- | --- |
| VPN server | `svpn server` through the VPS's system resolvers. The query and the answer travel inside the SSH connection |
| `via = local` | SVPN on the client. The resolvers come from `local` or from the system (see below) |

`local` sets the resolvers for `via = local`. Without `local`, SVPN takes the
`nameserver` lines from `/etc/resolv.conf`, and on OpenWrt from
`/tmp/resolv.conf.d/resolv.conf.auto`. Addresses in 127.0.0.0/8 are skipped so
that there is no loop with dnsmasq. The queries leave through the WAN
interface.

Cache:

- An answer is kept until its TTL runs out. For negative answers (name not
  found) the lifetime comes from the SOA record, as in RFC 2308. When SVPN
  serves an answer from the cache, it lowers the TTL by the time the answer has
  been stored.
- If the exit does not answer (timeout, lost link, SERVFAIL from the resolver),
  SVPN gives the client the last saved answer, even if its TTL has run out.
  The TTL in such an answer is at most 30 seconds. If nothing is saved, the
  client gets SERVFAIL.
- After a failure SVPN sends no new queries for the same name for 5 seconds.
- The cache holds at most 4096 entries. When it is full, the entries with the
  smallest remaining TTL are dropped first.

For the clients' queries to reach the tunnel, dnsmasq on the router must send
them through the tunnel address:

```
list server '1.1.1.1@10.77.0.2'
```

`10.77.0.2` is the tunnel address; replace it with your own. The address
`1.1.1.1` can be anything: SVPN answers instead of it. Remove the other
`server` lines from the dnsmasq configuration, or dnsmasq will keep sending
queries there too.

Limits:

- Only UDP/53 is intercepted. DNS over TCP, DoT and DoH pass as ordinary
  traffic.
- If an answer does not fit the tunnel MTU, SVPN gives the client a truncated
  answer (the TC flag). The client then asks for the full answer over TCP, as
  it normally would.
- SVPN still learns the addresses for `names` sticky blocks through the system
  resolver.
- IPv6 is not tunneled. AAAA queries are handled like any others.
- SVPN resolves the addresses of its own servers through the system resolver,
  so DNS on the router must work without the tunnel. Alternatively, use
  addresses instead of names in `server`.
- Until at least one link is ready, queries pass as they always did.
- DNS counters are in the periodic report: `dns: queries | cache | stale | moved | failed`.

## Telegram proxy

The client can accept Telegram's MTProto connections itself. This replaces
a separate `mtg` or MTProxy on the client's machine.

Add the block:

```hcl
telegram_proxy {
  listen      = "0.0.0.0:8081"
  secret_file = "/etc/svpn/telegram.secret"
}
```

| Setting | What it sets |
| --- | --- |
| `listen` | The address and port where the client accepts Telegram connections |
| `secret_file` | The file with the secret of a `tg://proxy` link |

Without the block the proxy is off. The `listen` port must be open in the
firewall. Stop `mtg` if it already runs on this port.

The secret file is read once at start. The file has one line: `ee`, then 32
hex digits of the key, then the domain in hex. `mtg generate-secret --hex`
writes a file of the same format.

How a connection passes:

1. The Telegram client connects to `listen`.
2. The client signs the ClientHello with the secret. SVPN checks the
   signature and the creation time.
3. SVPN answers with a TLS 1.3 handshake. To the provider it looks like an
   HTTPS connection to the domain in the secret.
4. The client names a datacenter. SVPN connects to the datacenter and
   relays the stream.

SVPN does not read the messages. They are encrypted with the keys of the
client and Telegram.

The datacenter connection follows the routing table. On the hub it goes
through the tunnel like any other traffic of the machine.

Limits:

- Only Fake TLS with an `ee` secret is accepted. The `dd` and classic modes
  are not.
- The datacenter addresses are built into the binary, as in Telegram
  Desktop.
- Up to 256 clients are served at once. Other connections are closed at
  once.
- The hello must arrive within 10 seconds.
- Calls do not go through an MTProto proxy. Calls need another path.

SVPN closes the connection without contacting a datacenter in three cases.
The hello is signed with another secret. The hello was sent before. The
traffic is not Telegram's.

The periodic report has the counters: `telegram proxy: accepted N |
rejected N | active N`.

## VPN for phones and computers: IKEv2

The client can act as an IKEv2 VPN server. A phone or a laptop connects with
the VPN client built into its system. No app is needed. The device's traffic
arrives in the client's tunnel and goes to an exit like the machine's own.

The client accepts connections on UDP 500 and 4500 on every address. These
ports must be open in the firewall and reachable from outside.

Add the block:

```hcl
# The connected LAN stays direct; everything else follows SVPN exit rules.
sticky "home" {
  ips = ["192.168.0.0/24"]
  via = local
}

ikev2 {
  identity  = "router.example.com"
  cert_file = "/etc/ssl/acme/router.example.com.fullchain.pem"
  key_file  = "/etc/ssl/acme/router.example.com.key"
  clients   = "10.78.0.0/24"
  dns       = ["192.168.0.1"]

  user "anna" {
    password_file = "/etc/svpn/ikev2-anna.pass"
  }
}
```

| Parameter | What it sets |
| --- | --- |
| `identity` | The server's name. The client checks that the certificate carries it |
| `cert_file` | The server's certificate in PEM. The whole chain, the server's certificate first |
| `key_file` | The certificate's private key in PEM |
| `clients` | The network the devices get their addresses from |
| `dns` | One to three DNS servers the devices receive |
| `user "name"` | Who may connect. `password_file` holds one line with the password |

Without the block the server is off. When any of the five parameters is set,
all five are required, and at least one user.

The key may be RSA or ECDSA P-256, in PKCS#8, PKCS#1 or SEC 1 form. A Let's
Encrypt certificate works, and so does a self-signed one. The device must
trust the certificate's issuer. For Let's Encrypt that needs no step.

Settings on the device:

| Field | Value |
| --- | --- |
| Type | IKEv2 |
| Server | Address or domain of the machine with the client |
| Remote ID | `identity` |
| User name and password | The name of the `user` block and the password from its file |
| Local ID | Anything |
| Algorithms | Default |

How a connection proceeds:

1. The device and the client agree on algorithms and keys.
2. The client shows its certificate and a signature. The device checks them.
3. The device sends its name and password. The client checks them.
4. The client gives the device an address of `clients` and the servers of `dns`.
5. The device's traffic goes into the tunnel to the client, and from there to
   an exit.

AES-GCM and AES-CBC with SHA2-256 are supported, with 128 and 256 bit keys,
and the Diffie-Hellman groups 14, 19, 31 and 2. The default suite of Android,
iOS and macOS is among them.

The devices' traffic follows the client's rules. `sticky` blocks,
`via = local` and `fallback_sticky` act as for the machine's own traffic. At
the exit every device comes from the client's address.

To let a device reach the home network, add a `sticky` block with that
network's addresses and `via = local`. Without it the traffic to the home
network goes to an exit. The DNS server `192.168.0.1` of the example has to be
in such a block too.

Limits:

- IPv4 only.
- Connection by name and password. Device certificates are not accepted.
- The `clients` network is from /16 to /29: from 65 534 down to 6 addresses for
  the devices.
- Each TCP connection of a device is held to 1200 byte segments. That leaves
  room for the tunnel.
- Rekeying the device's encryption keys works without PFS. With PFS it does
  not.
- When a device is silent for a minute, the client asks whether it is alive,
  every twenty seconds, three times. Without an answer the session ends and
  the address is free again.
- The certificate and the key are read once at startup. Restart the client
  after the certificate is renewed.

The counters are in the periodic report: `ikev2: clients N | addresses N |
connected N | refused N | in N pkt / N B | out N pkt / N B`.

## Country and ASN databases

Both databases belong on the **client**, not on the VPSs. The directory and
files are root-only:

```bash
sudo install -d -m 700 /etc/svpn
YEAR_MONTH=$(date +%Y-%m)

curl -fL "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.csv" -o /tmp/country.csv
sudo install -m 600 /tmp/country.csv /etc/svpn/country.csv

curl -fL "https://download.db-ip.com/free/dbip-asn-lite-${YEAR_MONTH}.csv.gz" -o /tmp/asn.csv.gz
gzip -dc /tmp/asn.csv.gz | sudo tee /etc/svpn/asn.csv >/dev/null
sudo chmod 600 /etc/svpn/country.csv /etc/svpn/asn.csv
```

The country database is `server-country` from
[ip-location-db](https://github.com/sapics/ip-location-db) (RIR statistics,
BGP and operator geofeeds, published daily). It determines the destination
country (needed by `countries` selectors); ASN Lite (DB-IP, monthly)
determines the network (needed by `asn` selectors and `sticky-asn`). SVPN
loads the CSV files at startup; after a manual update
restart the service (`sudo systemctl restart svpn`) — or let a background
job own the updates (next section): it replaces the file and svpn re-reads
the table itself.

Nothing manual anymore: background jobs keep the databases current (next
section).

## Background jobs

`job` blocks are a transparent systemd-style scheduler: svpn runs your
script on a timer and does not interpret the result. For the databases it
is one flag, no blocks at all:

```hcl
geo     { db = "/etc/svpn/asn.csv";     auto_job_update = true }
country { db = "/etc/svpn/country.csv"; auto_job_update = true }
```

The built-in job already does everything: checks freshness (`run_if`),
downloads into a temporary file (safe under concurrent runs), validates the
size and installs the database atomically. svpn picks it up **live, without a
restart**. For your own mirror or schedule take the sample block
`svpn example job-geo-update` — the same built-in job printed as config
(and turn `auto_job_update` off, or the labels collide):

```hcl
job "geo-update" {
  every   = "1h"     // attempt interval; the first one at startup
  timeout = "10m"    // SIGKILL bound (default 10m)
  run_if  = <<EOF    // exit 0 — there is work; anything else — a cheap skip
    …freshness check…
  EOF
  run     = <<EOF    // /bin/sh -c, like hooks
    …the script…
  EOF
  reload  = ["geo"]  // after exit 0: re-read the tables (geo / country)
}
```

Semantics:

- **Attempts**: application start and then every `every`. A running job is
  never stacked — its next attempt waits. A failure is logged and counted
  (`jobs: runs / failures / timeouts` in the report); the retry follows the
  schedule.
- **Degraded start**: the database is missing but a job with
  `reload = ["geo"]` exists — the start is not blocked: sticky-asn behaves
  as balance, the log says
  `vpn: degraded start — geo database missing, job … fetching it`, and every
  report carries `geo: missing (job …)` until the job delivers.
- **Reload**: a file that does not parse keeps the previous table in memory;
  the disk is never touched — the file's content is your script's
  responsibility.
- **Environment** (never hardcode paths):

| variable | meaning |
|---|---|
| `SVPN_OS` | `linux` / `macos` / `openwrt` |
| `SVPN_GEO_DB`, `SVPN_COUNTRY_DB` | database paths from the config |
| `SVPN_CONFIG_DIR` | the config file's directory |
| `SVPN_JOB` | the job label |

- **Output**: the tail (~16 lines) lands in the log prefixed `job[name]:` —
  scripts may print secrets, the full output is not stored.
- **Sleep/suspend stretches intervals** — the timers are monotonic, as in
  systemd.

Manual control:

```bash
svpn job list --config vpn.hcl            # declared jobs
svpn job run geo-update --config vpn.hcl  # run now, output on screen,
                                          # exit code is the job's (124 = timeout)
```

`superseded: scripts/update-asn-db.sh — replaced by the
svpn example job-geo-update template; the script is removed.`

## Server hooks

`server_up` and `server_down` run on the VPSs and at the local egress on the
client. When these fields are absent, `serve` runs the embedded
`scripts/server-up` and `scripts/server-down` from the current binary.

Global defaults live in the `hooks` block; per-server overrides live inside
the server block (heredocs keep multiline commands readable):

```hcl
hooks {
  server_up = <<EOF
sysctl -w net.ipv4.ip_forward=1
EOF
}

server "de" {
  address    = "198.51.100.20"
  server_up = "echo custom variant for this server only"
}
```

To customize the embedded script, inspect it, save it, edit it and point the
config at it:

```bash
svpn example server-up > server-up
svpn example server-down > server-down
$EDITOR server-up server-down
```

Hooks receive these environment variables:

- `SVPN_EVENT` — `up` or `down`;
- `SVPN_TUN_NAME` — the TUN name;
- `SVPN_TUN_ADDR` — this side's tunnel address;
- `SVPN_PEER_ADDR` — the other side's tunnel address;
- `SVPN_SESSION_ID` — the process PID.

The timeout is 10 seconds. A failing `up` prevents the session from starting;
a failing `down` is only logged.

## Client hooks

In auto mode the embedded `scripts/client-up` and `scripts/client-down` from
the current binary run. The exact text can be inspected before starting:

```bash
svpn example client-up
svpn example client-down
```

The script receives `SVPN_SERVER_ADDRS` and `SVPN_OS`, then:

1. adds a `/32` host route to every VPS through the original path;
2. adds `0.0.0.0/1` and `128.0.0.0/1` through the TUN;
3. removes only this session's routes on shutdown.

Manual overrides live in the `hooks` block: `up_command`/`down_command` (a
string for `/bin/sh -c`) or `up_script`/`down_script` (a path to an executable
file). Directions are independent: you can keep the automatic up and provide a
custom down. An explicit command disables the embedded script only for its
own direction. Commands receive the same variables as server hooks and share
the same 10-second timeout.

## SSH checks and host keys

The client needs a private key, and its public part must be authorized on the
VPS. Use an absolute key path (relative paths in the config are resolved
against the config file's directory). If the key is passphrase-protected,
load it into `ssh-agent` first.

Without `host_key` SVPN uses TOFU and stores the fingerprint in its
known-hosts file. For strict checking obtain the fingerprint from the provider
and add `host_key = "SHA256:..."` to the server block. An empty value is not
needed.

## Transport

By default SVPN uses SSH camouflage and UDP. If UDP is blocked, set
`mimic = ["ssh"]` in the `transport` block. The UDP port range is the string
`udp_ports = "60000-60009"`.

`tcp_port` is a fixed TCP-fallback port. In auto mode it is optional and
ephemeral by default, so no setting is required. With `mimic = ["ssh"]` and
no UDP strategies it is required: a TCP-only server needs a known port.
`mimic` and `tcp_port` can be set per server inside its block: different VPSs
may use different camouflage sets.

## Autostart

```bash
sudo install -d -m 700 /etc/systemd/system
sudo tee /etc/systemd/system/svpn.service >/dev/null <<'EOF'
[Unit]
Description=SVPN
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/svpn multi --config /etc/svpn/vpn.hcl
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now svpn
systemctl status svpn
journalctl -u svpn -f
```

For a single server replace `multi` with the plain invocation:
`ExecStart=/usr/local/bin/svpn --config /etc/svpn/vpn.hcl`.

## `svpn setup` details

`svpn setup --config FILE` prepares every VPS from the configuration: it
detects the environment, installs the missing approved packages (`curl`,
`tar`, `gzip`, `awk`, `ip`, `nft`, `sysctl`, CA certificates), downloads the
SVPN release from GitHub on the VPS itself and installs the binary. The
configuration is never modified; setup creates no hook files.

Supported environments: Debian/Ubuntu and Rocky/CentOS Stream (GNU libc) on
x86_64 and aarch64 with hardware AES. SSH access as `root` or as a regular user with
passwordless `sudo -n`; passwords and interactive sudo are not supported.
OpenWrt, Alpine and musl are not covered.

Repeat runs and versions:

- Only the managed file `/usr/local/bin/svpn` is overwritten. The replacement
  is atomic; the report shows `partial` for a partial install.
- The client's exact version is preferred. If its release or platform archive
  is unavailable, the latest stable release with compatible control/hook
  metadata is selected and the reason is reported. A checksum failure is an
  error, never a switch to another release.
- A selected older version may replace a newer installation; setup reports
  this explicitly in a `downgrade=` field.

After installation the binary hash, mode and version are verified. Setup
never starts SVPN and never executes the hooks: it activates no routes, NAT,
DNS or firewall, creates no services and does not touch the local egress.

Hosts are processed in configuration order; one failing host does not stop
the others. Every host prints a
`SETUP host=… status=success|failed|partial|unknown|not-attempted` line with
the selected version, a `downgrade=` field and the `changed=` list. The
aggregate exit code is nonzero after any failure. Interruption (Ctrl+C,
SIGTERM) stops new hosts: the active host is reported `unknown`, the remaining
ones `not-attempted`.

## State and limits

In the foreground watch for the `serving` and `local-exit: ready` lines. With
systemd use `journalctl -u svpn -f`. Repeated runs of identical configurations
take address pairs from the `10.77.0.0/16` pool. On a conflict inspect the
used addresses with `ip addr`.

`fallback_sticky.state` stores the owners of ASN groups and sticky groups.
By default it is a path beside the geo database with a `.state.json` suffix.
State survives restarts. No snap-back is performed.

## Web dashboard

The client (not the server) can serve its state to a browser. It is off by
default and listens on loopback only:

```bash
sudo -E svpn --server 203.0.113.10 --web-listen 127.0.0.1:8080
```

or in the config (run with `svpn multi --config vpn.hcl` only, without
client flags):

```hcl
dashboard {
  listen = "127.0.0.1:8080"
}
```

What it shows:

- **Where traffic goes** ranks the same hub-accounted inner IP bytes by actual exit (including local), destination ASN and destination IPv4. Choose *Since start* for volume including closed flows, or *Right now* for the last hub sampling interval in Mbit/s. Rank by RX+TX, received or sent; percentages use the selected direction. Select a name to inspect its currently visible flows, not a historical connection log.
- ASN is pinned when the flow opens; a missing lookup goes to *Unknown ASN*. The snapshot retains up to 256 named IPs and 256 named ASNs per period. Smaller buckets fold into *Other · pooled*: totals stay exact, named entries may omit earlier evicted bytes. This accounting is memory-only and restarts with the client; the history ranges of the Traffic chart below are what can reach the disk.
- An overview: ready servers, RX/TX in Mbit/s, active connections and local-exit
  readiness. `ready` means the link is ready, not an end-to-end internet check.
- **Traffic** is one chart of VPN inner IP traffic. It is not all WAN traffic
  and not local-exit throughput. The page measures the **5 min** range itself:
  one sample a second, each server a layer. An hour, a day, a week, a month,
  yesterday and any custom window are read from the database on the client
  (see "Traffic history"). The chart breaks traffic down by server including
  local exit, by sticky rule and by destination network. A network is labelled
  with its ASN and the organization's name. A gap means the client was not
  running. The live window exists only in the open tab and is cleared when
  the client restarts. Hover the chart to see every series at that point. A
  server keeps one colour over every range.
- Compact server rows; expand details for addresses, weights, cumulative counters
  and the last failure reason.
- Sticky rules in first-match order: selectors, allowed exits, current owners,
  connections and RX/TX. Local is explicit; resolved-IP counts apply only to DNS
  rules. Traffic matching no sticky rule appears as Fallback.
- Flows: address/port search, protocol/exit filters and 50-row pages. Pause
  freezes only the table; the overview stays live.
- `svpn` process resources: RSS, CPU as a percentage of one core, cumulative
  user+system CPU time, logical CPU count and uptime. Current RSS comes from
  `/proc/self/status` on Linux; when it is unavailable, peak RSS from
  `getrusage` is shown and explicitly labelled. The browser derives CPU percent
  from two fresh snapshots of a cumulative counter: after a restart, API gap or
  stale state it shows an unknown value rather than an invented average. A value
  above 100% means multithreaded load, not an error.
- Interface: a dark theme with a soft glow and translucent cards. One accent
  colour marks the active menu item, the selected control and the keyboard
  focus. The other colours show status, the receive and send directions, and
  the traffic series. A server keeps one colour in the chart, the legend, the
  bars and the tables. Text uses the system font. Monospace is kept for
  addresses, ports and selectors. The first row is tiles with large numbers,
  followed by the chart across the full width. The header shows the pool
  servers: state, transport and latency. The theme follows the system until
  you pick one. The choice is kept only in the open tab. `/` focuses the flow
  search. `Esc` clears the search. *Clear filters* resets the search, the
  filters and the explorer drill-down. There are no external fonts, images or
  CDNs: the icons are SVG inside the page. Motion is switched off under
  `prefers-reduced-motion`.
- Job state, last successful attempt, failure reason and next run; ASN/Country
  database loading time in this process, range counts and update outcomes. Failed
  updates retain the previous table. A non-zero `run_if` exit skips the attempt;
  a gate spawn failure or timeout is a failed attempt, visible in the job state,
  database update error and corresponding counter.
- **Pinned groups** sit under Rules & exits, below the rules. The block shows
  which exit each group is pinned to. An ASN group is named by its
  organization from the ASN table, for example "AS16509 · Amazon.com, Inc.".
  The exit is shown as the server name and colour. Groups are sorted by
  traffic since start. The block is folded: its heading shows only the number
  of groups. Click the heading to open the list. In *Destination networks* a
  network shows the colour and name of its exit. Technical counters stay in
  collapsible diagnostics.

Rule bytes are cumulative for this client process: TX is a complete inner IP
packet accepted by the hub queue; RX is a packet written to the client TUN. This
is not an acknowledgement from the remote application. Rejected/full queues,
invalid packets and failed writes add no bytes. Attribution is pinned when a
flow opens: DNS refresh does not reclassify a live flow, and close/reconnect does
not reset totals. This accounting includes local exit; the VPN chart does not.

An API failure or a snapshot unchanged for over five seconds visibly marks the
screen stale. Rates and live RSS/CPU values become unknown, not zero. Recovery
does not invent a rate across the missing interval. Cumulative CPU time and
uptime are based on the last known start and are not proof that the process is
answering right now. Cumulative counters are labelled since client start;
recent error/drop increments are shown separately.

Two addresses:

- `http://127.0.0.1:8080/` — the page with the tables (refreshes every second);
- `http://127.0.0.1:8080/api/state` — the same snapshot as JSON.

The dashboard is read-only: it cannot change routes or sticky groups. A
non-loopback address is refused — the client will not listen in the open. On a
router, reach it through an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 root@router
```

and open `http://127.0.0.1:8080/` in your local browser.

The page and JS modules are embedded in the binary: no npm packages, CDN, external
fonts or services. Dashboard checks without npm dependencies:

```bash
node --test e2e/test_dashboard.mjs
node e2e/test_dashboard_browser.mjs
# Optional: save desktop/mobile renders
DASHBOARD_SCREENSHOTS=/tmp/svpn-dashboard-preview node e2e/test_dashboard_browser.mjs
```

The browser check requires installed Chrome; override its path with `CHROME`.
CI runs it on Linux. The static fixture server and its control endpoints exist
only in the self-check, never in SVPN.

## Traffic history

The dashboard chart remembers five minutes. To look further, the client
records the same counters into SQLite on the client once a minute:

```hcl
stats {
  db = "/var/lib/svpn/stats.sqlite"
}
```

Without a config, use the flag `--stats-db FILE`. The directory is created if
it does not exist; without the block or the flag nothing is written. The
database lives on the client only: no server and no export.

What is kept, per minute in UTC:

| Series | Key | Metrics |
| --- | --- | --- |
| server | `host:port` | RX/TX bytes and packets, opened, closed, failed opens, drops, active flows |
| local exit | — | the same |
| rule | server × sticky rule; `fallback` for traffic without a rule | RX/TX bytes, active flows |
| network | ASN × server, the 20 busiest of the minute | RX/TX bytes, active flows |

The server and the local exit get a row every minute the client runs; a rule
or a network only for a minute with traffic. So a stretch without rows is a
client that was off, not zero traffic. As everywhere on the dashboard, this
is inner IP traffic, not all WAN traffic.

Three tiers: minutes are kept for a day, the hours folded from them for a
week, the days folded from the hours for 30 days. For three servers and a
few dozen networks that is about 2 MB a month with a 4 MB journal peak. If
the main file reaches 16 MB, the client logs a warning and cuts what it
keeps — first minutes older than two hours, then hours and days.

A database error never touches the VPN. The hub hands the minute to its own
thread through a non-blocking queue and does not wait for the disk. A failed
write is logged at most once in ten minutes; minutes pile up for two hours
and are written once the database is available again, and the error shows in
the Traffic section and the `history` field of the snapshot. At start the
file is checked with `integrity_check`: a damaged file is read row by row and
whatever still reads is moved into a new file; if nothing reads, the file is
deleted and started over. The journal left by a crash (the `-wal` file) is
replayed by SQLite itself. An unwritable directory or a full disk is not
damage: the file stays, the status shows the reason, and the attempts go on.

The **Traffic** section reads ranges longer than five minutes from the
database through `GET /api/history`. The
period is `range=1h`, `24h`, `7d` or `30d` — a window up to now — or
`from=<unix>&to=<unix>`, any window of up to 30 days. The resolution follows
the age of the window's start, because nothing is kept longer than its tier:
by the minute up to a day old (with a quarter of an hour of slack), by the hour
up to a week, by the day beyond. The caption under the graph says how wide a
point is. The other fields: `kind` is `link` (servers and the local exit),
`rule` or `network`; `top` (how many series to return, up to 32, 8 by default)
and `link` (one server or `local`) are optional. No series exceeds 400 points:
a day is drawn in four-minute buckets.

The chart has windows of its own. *Yesterday* shows the whole day before
this one by the browser's calendar, in one click. *Custom…* opens two
date-and-time fields and an Apply button (Enter works too): it starts on the
last day and is checked in place — the end after the start, at most 30 days. A
window that does not reach now is not refreshed by itself; the others are read
again once a minute while the chart is on screen.

Networks are named by their organization from the same ASN CSV the dashboard
serves. The history endpoint reads the CSV in one pass whenever a network has
no name yet and keeps the names itself: the chart shows them before the browser
has loaded its dictionary and after it has been freed. The browser's copy stays
as a fallback. Without an ASN database networks show their number.

## Using only part of the features

Only sticky by names, no databases:

```hcl
server "nl" { address = "203.0.113.10" }

sticky "claude" {
  names = ["claude.ai"]
  via   = ["nl"]
  every = "5m"
}
```

Only ASN groups (automatic sticky for everything):

```hcl
geo { db = "/etc/svpn/asn.csv" }

fallback_sticky {
  strategy = "sticky-asn"
}

server "nl" { address = "203.0.113.10" }
server "de" { address = "198.51.100.20" }
```

Only a local egress by names:

```hcl
server "nl" { address = "203.0.113.10" }

sticky "home" {
  names = ["printer.lan", "nas.home"]
  via   = local
  every = "5m"
}
```

`countries` selectors need `country.db`; `asn` selectors and
`strategy = "sticky-asn"` need `geo.db`. Do not add blocks your scenario does
not need.

## Limits

- Only IPv4 is tunnelled. IPv6 is not protected by this configuration.
- SVPN does not intercept DNS, except in the `dns { mode = "exit" }` mode;
  see "DNS from the exit". The system resolver stays yours, and SVPN resolves
  only the names from its sticky blocks itself.
- A name behind a large CDN resolves into thousands of addresses shared with
  other services: the sticky group pins them too, until the records wash out.
  Use `ips` for precise cases.
- The complete Linux example uses TUN, root, `iproute2` and `nftables`.
- Client hooks do not run after `SIGKILL`. The kernel closes TUN and sockets.
  The next start must restore its routes and rules. Do not use hooks for
  irreversible changes to resources you do not own.
