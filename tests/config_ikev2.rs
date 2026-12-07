//! The `ikev2` block of the config.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use svpn::config::parse;
use svpn::ikev2::Settings;

const MULTI: &str = r#"tunnel {
  peer_name = "svpn0"
}
server "a" {
  address = "vpn.example"
}
"#;

/// A config directory with the two passwords in it.
fn base() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "svpn ikev2 config {}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("dmitry.pass"), "secret\n").unwrap();
    std::fs::write(base.join("anna.pass"), "hunter2").unwrap();
    base
}

fn ikev2(base: &Path, block: &str) -> Result<Option<Settings>, String> {
    let text = format!("{MULTI}ikev2 {{\n{block}}}\n");
    parse(&text, base, true)
        .map(|args| args.ikev2)
        .map_err(|error| error.to_string())
}

const FULL: &str = r#"  identity  = "router.example.com"
  cert_file = "router.example.com/fullchain.pem"
  key_file  = "router.example.com/privkey.pem"
  clients   = "10.78.0.0/24"
  dns       = ["192.168.0.1"]

  user "dmitry" {
    password_file = "dmitry.pass"
  }
  user "anna" {
    password_file = "anna.pass"
  }
"#;

// ── parsing ──

#[test]
fn without_the_block_the_server_is_off() {
    let base = base();
    assert!(parse(MULTI, &base, true).unwrap().ikev2.is_none());
    // An empty block says nothing: off, like every other block.
    assert!(ikev2(&base, "").unwrap().is_none());
}

#[test]
fn a_full_block_names_the_server_its_clients_and_their_network() {
    let base = base();
    let settings = ikev2(&base, FULL).unwrap().unwrap();
    assert_eq!(settings.identity, "router.example.com");
    assert_eq!(settings.clients.to_string(), "10.78.0.0/24");
    assert_eq!(settings.dns, vec![std::net::Ipv4Addr::new(192, 168, 0, 1)]);
    // Relative paths are the config directory's.
    assert_eq!(
        settings.cert_file,
        base.join("router.example.com/fullchain.pem")
    );
    assert_eq!(
        settings.key_file,
        base.join("router.example.com/privkey.pem")
    );
    // The passwords come from the files, a trailing newline dropped.
    assert_eq!(
        settings.users,
        vec![
            ("dmitry".to_owned(), "secret".to_owned()),
            ("anna".to_owned(), "hunter2".to_owned())
        ]
    );
    // The rest of the config parses as before.
    let args = parse(&format!("{MULTI}ikev2 {{\n{FULL}}}\n"), &base, true).unwrap();
    assert_eq!(args.server.len(), 1);
    assert_eq!(
        (
            args.server[0].label.as_str(),
            args.server[0].server.as_str()
        ),
        ("a", "vpn.example")
    );
    assert!(args.telegram_proxy.is_none());
}

#[test]
fn one_of_the_five_without_the_others_is_an_error() {
    let base = base();
    let required = "config: ikev2 requires identity, cert_file, key_file, clients and dns";
    let attributes = [
        "  identity  = \"router.example.com\"\n",
        "  cert_file = \"router.example.com/fullchain.pem\"\n",
        "  key_file  = \"router.example.com/privkey.pem\"\n",
        "  clients   = \"10.78.0.0/24\"\n",
        "  dns       = [\"192.168.0.1\"]\n",
    ];
    let user = "  user \"dmitry\" {\n    password_file = \"dmitry.pass\"\n  }\n";
    for (dropped, _) in attributes.iter().enumerate() {
        let block: String = attributes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != dropped)
            .map(|(_, attribute)| *attribute)
            .chain([user])
            .collect();
        assert_eq!(
            ikev2(&base, &block).unwrap_err(),
            required,
            "without {dropped}"
        );
    }
    // A user without the rest of the block is not a server either.
    assert_eq!(ikev2(&base, user).unwrap_err(), required);
}

#[test]
fn the_five_without_a_user_are_not_a_server() {
    let base = base();
    let block = "  identity  = \"router.example.com\"\n  cert_file = \"router.example.com/fullchain.pem\"\n  key_file  = \"router.example.com/privkey.pem\"\n  clients   = \"10.78.0.0/24\"\n  dns       = [\"192.168.0.1\"]\n";
    assert_eq!(
        ikev2(&base, block).unwrap_err(),
        "config: ikev2 requires at least one user block"
    );
}

#[test]
fn a_mistake_in_the_block_names_its_place() {
    let base = base();
    let error = |block: &str| ikev2(&base, block).unwrap_err();
    let head = "  identity  = \"r\"\n  cert_file = \"c.pem\"\n  key_file  = \"k.pem\"\n  clients   = \"10.78.0.0/24\"\n  dns       = [\"192.168.0.1\"]\n";
    // An unknown attribute.
    assert!(
        error(&format!(
            "{head}  listen = \"0.0.0.0\"\n  user \"a\" {{ password_file = \"dmitry.pass\" }}\n"
        ))
        .contains("unknown attribute listen")
    );
    // A network that is not one, too small, or too large.
    let with_clients = |clients: &str| {
        format!("{head}  user \"a\" {{ password_file = \"dmitry.pass\" }}\n")
            .replace("10.78.0.0/24", clients)
    };
    assert!(error(&with_clients("10.78.0.1/24")).contains("invalid clients network 10.78.0.1/24"));
    assert!(error(&with_clients("10.78.0.0/30")).contains("too small"));
    assert!(error(&with_clients("10.0.0.0/8")).contains("too large"));
    assert!(error(&with_clients("10.78.0.0")).contains("too small"));
    // No resolver, or one that is not an address.
    assert!(
        error(
            &format!("{head}  user \"a\" {{ password_file = \"dmitry.pass\" }}\n")
                .replace("dns       = [\"192.168.0.1\"]", "dns       = []")
        )
        .contains("dns must list 1..=3")
    );
    assert!(
        error(
            &format!("{head}  user \"a\" {{ password_file = \"dmitry.pass\" }}\n")
                .replace("192.168.0.1", "router.lan")
        )
        .contains("invalid dns address router.lan")
    );
    // A user block that is not one, twice the same name, no name.
    assert!(
        error(&format!(
            "{head}  phone \"a\" {{ password_file = \"dmitry.pass\" }}\n"
        ))
        .contains("holds only `user \"name\" { ... }` blocks, found phone")
    );
    assert!(
        error(&format!(
            "{head}  user {{ password_file = \"dmitry.pass\" }}\n"
        ))
        .contains("holds only")
    );
    assert!(error(&format!("{head}  user \"dmitry\" {{ password_file = \"dmitry.pass\" }}\n  user \"dmitry\" {{ password_file = \"anna.pass\" }}\n")).contains("ikev2 user names must be distinct"));
    // Without the password file, or with an attribute beside it.
    assert!(
        error(&format!("{head}  user \"a\" {{}}\n"))
            .contains("ikev2 user a: password_file is required")
    );
    assert!(
        error(&format!(
            "{head}  user \"a\" {{\n    password_file = \"dmitry.pass\"\n    name = \"x\"\n  }}\n"
        ))
        .contains("unknown attribute name")
    );
    // A password file that is not there, or holds more than a line.
    assert!(
        error(&format!(
            "{head}  user \"a\" {{ password_file = \"missing.pass\" }}\n"
        ))
        .contains("read ikev2 password file")
    );
    std::fs::write(base.join("two.pass"), "one\ntwo\n").unwrap();
    assert!(
        error(&format!(
            "{head}  user \"a\" {{ password_file = \"two.pass\" }}\n"
        ))
        .contains("must hold one line")
    );
    std::fs::write(base.join("empty.pass"), "\n").unwrap();
    assert!(
        error(&format!(
            "{head}  user \"a\" {{ password_file = \"empty.pass\" }}\n"
        ))
        .contains("must hold one line")
    );
}

#[test]
fn an_absolute_password_file_stays_where_it_is() {
    let base = base();
    let path = base.join("dmitry.pass");
    let block = format!(
        "  identity  = \"r\"\n  cert_file = \"c.pem\"\n  key_file  = \"k.pem\"\n  clients   = \"10.78.0.0/24\"\n  dns       = [\"192.168.0.1\"]\n  user \"dmitry\" {{ password_file = \"{}\" }}\n",
        path.display()
    );
    assert_eq!(
        ikev2(&base, &block).unwrap().unwrap().users,
        vec![("dmitry".to_owned(), "secret".to_owned())]
    );
}
