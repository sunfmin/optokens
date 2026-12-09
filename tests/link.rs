//! `put` through the one-time link, the real binary: `tailscale` replaced by
//! the stand-in of `examples/standin.rs`, 1Password's Core by the stand-in of
//! `src/standin.rs`. `tailscale ip` answers
//! a loopback address, so the test reads the link from put's stderr and
//! submits the form to it as a browser would.
#![cfg(unix)]

mod common;

use common::link::{DOMAIN, PEM, Waiting};
use common::{FIRST_SYNC, Host, Ran};
use serde_json::{Value, json};

const TOKEN: (&str, &str) = ("OP_SERVICE_ACCOUNT_TOKEN", "ops_test_token");

/// `args` with the token, waiting on its link.
fn start(host: &Host, args: &[&str], env: &[(&str, &str)]) -> Waiting {
    common::link::start(host, args, &[&[TOKEN], env].concat())
}
/// A host whose `tailscale` has the address 127.0.0.1, and `cert` as given.
fn tailnet(cert: Value, items: Value) -> Host {
    Host::new(
        &["tailscale"],
        json!({ "core": { "items": items },
                "tailscale": { "ip": ["127.0.0.1"], "cert_domains": [DOMAIN], "cert": cert } }),
    )
}

fn no_cert() -> Value {
    json!({ "error": "Access denied: cert access denied" })
}

fn kinds(answer: &Value) -> Vec<&str> {
    answer["error"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["kind"].as_str().unwrap_or("-"))
        .collect()
}

fn get(host: &Host, args: &[&str]) -> Ran {
    host.run(args, &[TOKEN], None)
}

/// The owner's promise, through the link: a value submitted reaches only
/// the Core. It is in no command line (`ps`, as the stand-in Core sees it on
/// each call), no file in plaintext, and neither of put's outputs.
#[test]
fn fields_over_plain_http_store_once_and_a_second_post_is_gone() {
    const MARKER: &str = "MARKER-5c1e-through-the-link";
    let host = tailnet(no_cert(), json!([]));
    host.watch(&[MARKER]);
    let waiting = start(
        &host,
        &[
            "put",
            "--now",
            "db",
            "--fields",
            "Password, User",
            "--show",
            "User",
            "--set",
            "Host=db.internal",
            "--description",
            "CI database",
        ],
        &[("USER", "ci-runner")],
    );
    assert!(
        waiting.said.contains("optokens: plain HTTP on the tailnet, which WireGuard encrypts, because `tailscale cert` failed: it exited 1: Access denied: cert access denied. For HTTPS, an admin runs `sudo tailscale set --operator=ci-runner` once"),
        "{}",
        waiting.said
    );
    assert!(
        waiting.said.ends_with(
            "optokens: open this link to enter the secret for db / default (it works once, within 10 minutes):\n"
        ),
        "{}",
        waiting.said
    );
    let (port, path) = waiting.port_and_path();
    assert_eq!(waiting.url, format!("http://127.0.0.1:{port}{path}"));
    assert_eq!(path.len(), 33, "{path}");
    assert_eq!(
        host.core_calls(),
        FIRST_SYNC,
        "the vault is synced before the link"
    );

    let (status, page) = waiting.request("GET", "");
    assert_eq!(status, 200);
    assert!(
        page.contains("<h1>db/default</h1>") && page.contains("CI database"),
        "{page}"
    );
    assert!(page.contains(r#"name="f0" type="password""#), "{page}");
    assert!(page.contains(r#"name="f1" type="text""#), "{page}");

    // 1Password slow to store, so the link is still served when the second POST comes.
    let mut state = host.state();
    state["core"]["hang_ms"] = json!(1500);
    host.set_state(&state);
    let form = format!("f0={MARKER}&f1=svc");
    let (status, sent) = waiting.request("POST", &form);
    assert_eq!(status, 200, "{sent}");
    assert!(sent.contains("This link no longer works."), "{sent}");
    let (again, said) = waiting.request("POST", "f0=other&f1=other");
    assert_eq!(again, 410);
    assert_eq!(
        said,
        "This link was already used. Nothing more is accepted.\n"
    );

    let put = waiting.finish();
    assert_eq!(put.code, 0, "{}{}", put.stdout, put.stderr);
    assert_eq!(
        put.json(),
        json!({ "secret": "db/default", "changed": true, "pending": false, "kind": "static", "fields": ["Host", "Password", "User"], "undo": ["optokens rm db --now"] })
    );
    assert!(
        !put.stdout.contains(MARKER) && !put.stderr.contains(MARKER),
        "{}",
        put.stderr
    );
    let mut state = host.state();
    state["core"]["hang_ms"] = Value::Null;
    host.set_state(&state);
    let stored = get(&host, &["get", "db", "--json"]);
    assert_eq!(
        stored.json()["fields"],
        json!({ "Host": "db.internal", "Password": MARKER, "User": "svc" })
    );
    assert_eq!(stored.json()["description"], "CI database");
    assert_eq!(
        host.field_types("db"),
        json!({ "Host": "Text", "Password": "Concealed", "User": "Text" }),
        "--set and --show are plain, a hidden input concealed"
    );

    let calls = host.calls();
    for call in calls
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["program"] == "core")
    {
        common::unseen(call);
    }
    assert!(host.core_calls().contains(&"ItemsCreateAll".to_string()));
    for (path, bytes) in host.config_files() {
        let marker = MARKER.as_bytes();
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "{}",
            path.display()
        );
    }
}

#[test]
fn a_bare_put_over_https_stores_one_value() {
    let host = tailnet(json!({ "pem": PEM }), json!([]));
    let waiting = start(&host, &["put", "cloudflare"], &[]);
    assert_eq!(
        waiting.said,
        "optokens: open this link to enter the secret for cloudflare / default (it works once, within 10 minutes):\n"
    );
    let (port, path) = waiting.port_and_path();
    assert_eq!(waiting.url, format!("https://{DOMAIN}:{port}{path}"));
    let (status, page) = waiting.request("GET", "");
    assert_eq!(status, 200);
    assert!(page.contains(r#"<label for="f0">value</label>"#), "{page}");
    let (empty, again) = waiting.request("POST", "f0=");
    assert_eq!(empty, 400);
    assert!(again.contains("Every field needs a value."), "{again}");
    assert_eq!(waiting.request("POST", "f0=cf%2Btoken").0, 200);
    let put = waiting.finish();
    assert_eq!(put.code, 0, "{}", put.stderr);
    assert_eq!(
        put.json(),
        json!({ "secret": "cloudflare/default", "changed": true, "pending": true, "kind": "static", "fields": null, "undo": ["optokens rm cloudflare"] })
    );
    // Staged, as every write: this host reads it at once, the vault at the push.
    assert_eq!(get(&host, &["get", "cloudflare"]).stdout, "cf+token");
    assert_eq!(host.items(), json!([]));
    assert_eq!(get(&host, &["push"]).json()["pushed"], 1);
    assert_eq!(
        host.field_types("cloudflare"),
        json!({ "value": "Concealed" })
    );
    let cert = host
        .calls()
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["args"][0] == "cert")
        .cloned();
    assert_eq!(
        cert.unwrap()["args"],
        json!(["cert", "--cert-file", "-", "--key-file", "-", DOMAIN])
    );
}

#[test]
fn a_field_not_named_is_kept_and_shown_only_as_already_set() {
    let host = tailnet(no_cert(), json!([]));
    let first = host.run(
        &[
            "put",
            "--now",
            "aws",
            "--set",
            "Access Key ID=AKIA-kept",
            "--field-from-stdin",
            "Secret",
        ],
        &[TOKEN],
        Some(b"old-secret"),
    );
    assert_eq!(first.code, 0, "{}", first.stdout);
    let waiting = start(&host, &["put", "--now", "aws", "--fields", "Secret"], &[]);
    let (_, page) = waiting.request("GET", "");
    assert!(page.contains("<b>Access Key ID</b>: already set"), "{page}");
    assert!(
        !page.contains("AKIA-kept") && !page.contains("old-secret"),
        "{page}"
    );
    assert_eq!(waiting.request("POST", "f0=new-secret").0, 200);
    let put = waiting.finish();
    assert_eq!(put.json()["fields"], json!(["Access Key ID", "Secret"]));
    assert_eq!(
        get(&host, &["get", "aws", "--json"]).json()["fields"],
        json!({ "Access Key ID": "AKIA-kept", "Secret": "new-secret" })
    );
}

#[test]
fn a_link_no_connection_reached_names_doctor_and_stores_nothing() {
    let host = tailnet(no_cert(), json!([]));
    let waiting = start(
        &host,
        &["put", "db", "--fields", "Password"],
        &[("OPTOKENS_TEST_LINK_LIFETIME_MS", "300")],
    );
    let put = waiting.finish();
    assert_eq!(put.code, 2, "{}", put.stdout);
    assert_eq!(kinds(&put.json()), ["link_expired"]);
    assert_eq!(
        put.json()["error"][0]["fault"],
        "no value was submitted on the one-time link for `db/default` before it expired, so nothing was stored; no connection reached it"
    );
    assert_eq!(
        put.json()["error"][0]["fix"],
        "run `optokens doctor` (macOS's firewall), and see that the tailnet's ACL lets the device reach this host; then run the same `optokens put` again"
    );
    assert_eq!(host.core_calls(), FIRST_SYNC);
}

#[test]
fn a_link_opened_but_not_submitted_in_time_says_open_it_sooner() {
    let host = tailnet(no_cert(), json!([]));
    let waiting = start(
        &host,
        &["put", "db", "--fields", "Password"],
        &[("OPTOKENS_TEST_LINK_LIFETIME_MS", "1500")],
    );
    assert_eq!(waiting.request("GET", "").0, 200);
    let put = waiting.finish();
    assert_eq!(put.code, 2, "{}", put.stdout);
    assert_eq!(
        put.json()["error"][0]["fault"],
        "no value was submitted on the one-time link for `db/default` before it expired, so nothing was stored"
    );
    assert_eq!(
        put.json()["error"][0]["fix"],
        "run the same `optokens put` again, and open its new link sooner"
    );
}

#[test]
fn without_a_tailnet_nothing_is_stored_and_the_vault_is_not_read() {
    let missing = Host::new(&[], json!({}));
    let put = get(&missing, &["put", "db", "--fields", "Password"]);
    assert_eq!(put.code, 2);
    assert_eq!(kinds(&put.json()), ["tailscale_missing"]);
    assert_eq!(
        put.json()["error"][0]["fault"],
        "no one-time link can be served, so nothing is stored: `tailscale` is not on PATH"
    );
    assert_eq!(
        put.json()["error"][0]["fix"],
        "install Tailscale (https://tailscale.com/download) and put `tailscale` on PATH"
    );
    assert_eq!(missing.calls(), Value::Null);

    let down = Host::new(&["tailscale"], json!({ "tailscale": { "ip": [] } }));
    let bare = get(&down, &["put", "db"]);
    assert_eq!(kinds(&bare.json()), ["no_tailnet_address"]);
    assert_eq!(
        bare.json()["error"][0]["fault"],
        "no one-time link can be served, so nothing is stored: `tailscale ip`: it printed no address"
    );
    assert_eq!(bare.json()["error"][0]["fix"], "run `tailscale up`");

    // An address of the tailnet that is on no interface of this host.
    let elsewhere = Host::new(
        &["tailscale"],
        json!({ "tailscale": { "ip": ["192.0.2.7"] } }),
    );
    let put = get(&elsewhere, &["put", "db", "--fields", "Password"]);
    assert_eq!(put.code, 2);
    assert_eq!(
        put.json()["error"][0]["fault"],
        "no one-time link can be served, so nothing is stored: the tailnet address 192.0.2.7 is on no interface of this host"
    );
    assert_eq!(
        put.json()["error"][0]["fix"],
        "run tailscaled with its TUN device, not `--tun=userspace-networking`"
    );
    for host in [&down, &elsewhere] {
        assert!(host.core_calls().is_empty(), "{}", host.calls());
    }
}

#[test]
fn every_fault_of_the_command_line_is_refused_before_the_link() {
    let host = Host::new(&[], json!({}));
    let put = get(
        &host,
        &["put", "a/b", "--show", "User", "--set", "NOEQUALS"],
    );
    assert_eq!(kinds(&put.json()), ["bad_name", "bad_set", "bad_show"]);
    let both = get(&host, &["put", "p", "--fields", "Token", "--show", "User"]);
    assert_eq!(kinds(&both.json()), ["bad_show", "tailscale_missing"]);
    assert_eq!(
        both.json()["error"][0]["fault"],
        "`--show` names `User`, which `--fields` does not"
    );
    assert_eq!(
        both.json()["error"][0]["fix"],
        "name each `--show` label in `--fields` too"
    );
    let tailnet = tailnet(no_cert(), json!([]));
    let named = get(
        &tailnet,
        &[
            "put", "p", "--kind", "profile", "--fields", "1X,A", "--set", "A=1",
        ],
    );
    assert_eq!(kinds(&named.json()), ["not_env_name", "duplicate_label"]);
    assert!(
        !tailnet.calls().to_string().contains("\"cert\""),
        "no link is served for a refused put"
    );
}
