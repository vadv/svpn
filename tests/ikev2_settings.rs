//! Reading the IKEv2 server's settings: the certificate, the key, and the
//! addresses the clients are given.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use base64::Engine as _;
use svpn::ikev2::{Addresses, Settings, certificates};
use svpn::sticky::IpNet;

const CERT: &[u8] = include_bytes!("common/vpn-test-cert.der");
const KEY: &[u8] = include_bytes!("common/vpn-test-key.der");

/// A directory of this run for files the test writes, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("svpn-ikev2-settings-{}-{tag}", std::process::id()));
        std::fs::remove_dir_all(&path).ok();
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// PEM with the label and 64-column base64, the way `openssl` writes it.
fn pem(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for columns in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(columns).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn settings(scratch: &Scratch, cert: &str, key: &str) -> Settings {
    Settings {
        identity: "vpn.test".to_owned(),
        cert_file: scratch.write("cert.pem", cert),
        key_file: scratch.write("key.pem", key),
        users: vec![("dmitry".to_owned(), "secret".to_owned())],
        clients: IpNet::parse("10.78.0.0/24").unwrap(),
        dns: vec![Ipv4Addr::new(192, 168, 0, 1)],
    }
}

// ── certificates() ──

#[test]
fn every_certificate_of_a_file_is_read_in_order() {
    let one = certificates(&pem("CERTIFICATE", CERT)).unwrap();
    assert_eq!(one, vec![CERT.to_vec()]);
    // A chain: the server's own certificate first, as the file lists them.
    let mut other = CERT.to_vec();
    other.push(0);
    let chain = format!("{}{}", pem("CERTIFICATE", CERT), pem("CERTIFICATE", &other));
    assert_eq!(
        certificates(&chain).unwrap(),
        vec![CERT.to_vec(), other.clone()]
    );
    // A chain's private key may travel in the same file.
    let mixed = format!("{}{}", pem("CERTIFICATE", &other), pem("PRIVATE KEY", KEY));
    assert!(
        certificates(&mixed).is_err(),
        "only certificates are read here"
    );
    // Nothing to read is not an error, and there is nothing to read.
    assert!(certificates("\n \t\n").unwrap().is_empty());
}

#[test]
fn a_broken_certificate_file_is_refused() {
    // A block that does not end, text outside the blocks, a block that is
    // not base64, and an empty one.
    assert!(certificates("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
    assert!(certificates("junk\n-----BEGIN CERTIFICATE-----").is_err());
    let base64 = base64::engine::general_purpose::STANDARD.encode(CERT);
    assert!(certificates(&format!("-----BEGIN CERTIFICATE-----\n{base64}")).is_err());
    assert!(certificates(&pem("CERTIFICATE", &[])).is_err());
    let mut not_base64 = pem("CERTIFICATE", CERT);
    not_base64.insert("-----BEGIN CERTIFICATE-----\n".len(), '*');
    assert!(certificates(&not_base64).is_err());
}

// ── Settings::load ──

#[test]
fn a_certificate_with_its_key_and_name_loads_the_server() {
    let scratch = Scratch::new("load");
    let server = settings(
        &scratch,
        &pem("CERTIFICATE", CERT),
        &pem("PRIVATE KEY", KEY),
    )
    .load(Ipv4Addr::new(10, 77, 0, 2))
    .unwrap();
    assert_eq!(server.hub(), Ipv4Addr::new(10, 77, 0, 2));
    assert!(server.clients().is_empty());
    assert_eq!(server.addresses_taken(), 0);
    // A second certificate behind the first is the chain.
    let chain = format!("{}{}", pem("CERTIFICATE", CERT), pem("CERTIFICATE", CERT));
    settings(&scratch, &chain, &pem("PRIVATE KEY", KEY))
        .load(Ipv4Addr::new(10, 77, 0, 2))
        .unwrap();
}

#[test]
fn what_makes_a_client_refuse_the_server_is_refused_here() {
    let scratch = Scratch::new("refused");
    let good_cert = pem("CERTIFICATE", CERT);
    let good_key = pem("PRIVATE KEY", KEY);
    let error = |settings: Settings| {
        settings
            .load(Ipv4Addr::new(10, 77, 0, 2))
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default()
    };
    // A name the certificate does not carry.
    let mut other_name = settings(&scratch, &good_cert, &good_key);
    other_name.identity = "elsewhere.example".to_owned();
    assert!(error(other_name).contains("elsewhere.example"));

    // No certificate at all, and no file.
    assert!(error(settings(&scratch, "", &good_key)).contains("no certificate"));
    let missing = Settings {
        cert_file: scratch.0.join("missing.pem"),
        ..settings(&scratch, &good_cert, &good_key)
    };
    assert!(error(missing.clone()).contains("missing.pem"));
    assert!(
        error(Settings {
            key_file: scratch.0.join("missing.pem"),
            ..missing
        })
        .contains("missing.pem")
    );

    // A certificate that is not one.
    let not_a_cert = pem("CERTIFICATE", KEY);
    assert!(error(settings(&scratch, &not_a_cert, &good_key)).contains("certificate"));

    // A key that is not one.
    let not_a_key = pem("PRIVATE KEY", CERT);
    assert!(error(settings(&scratch, &good_cert, &not_a_key)).contains("PEM private key"));
    // And the label of some other block.
    let other_label = pem("CERTIFICATE", KEY);
    assert!(error(settings(&scratch, &good_cert, &other_label)).contains("PEM private key"));
}

// ── Addresses ──

fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

#[test]
fn addresses_are_leased_one_each_and_come_back() {
    let mut addresses = Addresses::new(net("10.78.0.0/24")).unwrap();
    assert!(addresses.is_empty());
    let first = addresses.lease().unwrap();
    let second = addresses.lease().unwrap();
    assert_eq!(
        (first, second),
        ("10.78.0.1".parse().unwrap(), "10.78.0.2".parse().unwrap())
    );
    assert_eq!(addresses.len(), 2);
    // The same address is not handed out twice.
    let third = addresses.lease().unwrap();
    assert_eq!(third, "10.78.0.3".parse::<Ipv4Addr>().unwrap());
    addresses.release(second);
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses.lease().unwrap(), second);
    // An address outside the network, or one never leased, changes nothing.
    addresses.release("10.78.1.1".parse().unwrap());
    addresses.release("10.78.0.200".parse().unwrap());
    assert_eq!(addresses.len(), 3);
    for address in [first, second, third] {
        addresses.release(address);
    }
    assert!(addresses.is_empty());
}

#[test]
fn an_exhausted_network_hands_out_nothing() {
    let mut addresses = Addresses::new(net("10.78.0.0/29")).unwrap();
    let leased: Vec<Ipv4Addr> = (0..6).filter_map(|_| addresses.lease()).collect();
    assert_eq!(leased.len(), 6);
    assert_eq!(
        leased[5],
        "10.78.0.6".parse::<Ipv4Addr>().unwrap(),
        "the broadcast is nobody's"
    );
    assert!(addresses.lease().is_none());
    addresses.release(leased[2]);
    assert_eq!(addresses.lease(), Some(leased[2]));
}

#[test]
fn a_network_without_room_for_clients_is_a_mistake() {
    for text in [
        "10.78.0.0/32",
        "10.78.0.0/31",
        "10.78.0.0/30",
        "10.78.0.1/32",
    ] {
        let error = Addresses::new(net(text))
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        assert!(error.contains("too small"), "{text}: {error}");
    }
    let error = Addresses::new(net("10.0.0.0/8"))
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_default();
    assert!(error.contains("too large"));
    // The smallest useful one has six addresses.
    assert_eq!(Addresses::new(net("10.78.0.0/29")).unwrap().len(), 0);
    let mut addresses = Addresses::new(net("10.78.0.0/29")).unwrap();
    assert!(addresses.lease().is_some());
}

// ── the report ──

#[test]
fn the_report_counts_what_happened() {
    let stats = svpn::ikev2::Stats::default();
    stats.connected.fetch_add(3, Ordering::Relaxed);
    stats.refused.fetch_add(1, Ordering::Relaxed);
    stats.packets_in.fetch_add(10, Ordering::Relaxed);
    stats.bytes_in.fetch_add(1500, Ordering::Relaxed);
    stats.packets_out.fetch_add(9, Ordering::Relaxed);
    stats.bytes_out.fetch_add(1400, Ordering::Relaxed);
    let report = svpn::ikev2::report(&stats, 2, 2);
    assert_eq!(
        report,
        "ikev2: clients 2 | addresses 2 | connected 3 | refused 1 | in 10 pkt / 1500 B | out 9 pkt / 1400 B"
    );
}
