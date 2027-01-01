//! The solver as cert-manager drives it, against fakes of the Kubernetes and netcup APIs.

mod fake;

use std::{env, error::Error};

use k8s_openapi::ByteString;
use kube::Config as KubeConfig;
use rustls::crypto::aws_lc_rs;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

use self::fake::{CUSTOMER, FakeCcp, FakeRest, PASSWORD, Zone, random_password};
use super::credentials::{half_set_hint, rejected_key_hint};
use super::*;

const SECRET: &str = "netcup-fake-secret";
const KEY: &str = "fake-netcup-key-for-offline-tests";
const ZONE: &str = "example.com";
const NAME: &str = "_acme-challenge.example.com";
const HOST: &str = "_acme-challenge";
const ZONES: [Zone; 2] = [
    Zone {
        id: 7,
        fqdn: ZONE,
        managed: true,
    },
    Zone {
        id: 8,
        fqdn: "legacy.org",
        managed: false,
    },
];

/// A cluster that holds the secret `SECRET` in `namespace` with `data`.
async fn cluster(namespace: &str, data: &[(&str, &str)]) -> MockServer {
    let server = MockServer::start().await;
    let data: serde_json::Map<String, Value> = data
        .iter()
        .map(|(key, value)| {
            (
                (*key).to_owned(),
                json!(ByteString(value.as_bytes().to_vec())),
            )
        })
        .collect();
    let path = format!("/api/v1/namespaces/{namespace}/secrets/{SECRET}");
    Mock::given(matchers::path(path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": SECRET, "namespace": namespace },
            "data": data,
        })))
        .mount(&server)
        .await;
    server
}

async fn rest_secret(key: &str) -> MockServer {
    cluster("default", &[("api-key", key)]).await
}

async fn legacy_secret(password: &str) -> MockServer {
    let customer = CUSTOMER.to_string();
    cluster(
        "default",
        &[
            ("api-key", KEY),
            ("customer-number", &customer),
            ("api-password", password),
        ],
    )
    .await
}

/// A solver that reaches netcup at `endpoint`, whichever API the secret selects.
fn solver(cluster: &MockServer, endpoint: &str) -> NetcupSolver {
    let _ = aws_lc_rs::default_provider().install_default();
    let config = KubeConfig::new(cluster.uri().parse().unwrap());
    let mut solver = NetcupSolver::new(Client::try_from(config).unwrap()).unwrap();
    solver.rest_endpoint = endpoint.parse().unwrap();
    solver.legacy_endpoint = endpoint.parse().unwrap();
    solver
}

async fn rest_setup() -> (MockServer, FakeRest, NetcupSolver) {
    let cluster = rest_secret(KEY).await;
    let netcup = FakeRest::start(KEY, &ZONES).await;
    let solver = solver(&cluster, &netcup.endpoint());
    (cluster, netcup, solver)
}

async fn legacy_setup() -> (MockServer, FakeCcp, NetcupSolver) {
    let cluster = legacy_secret(&PASSWORD).await;
    let netcup = FakeCcp::start(KEY, ZONE).await;
    let solver = solver(&cluster, &netcup.endpoint());
    (cluster, netcup, solver)
}

/// What cert-manager sends. `fqdn` is given without the trailing dot.
fn request(fqdn: &str, key: &str, config: Value) -> Challenge {
    serde_json::from_value(json!({
        "uid": "u",
        "action": "Present",
        "type": "dns-01",
        "dnsName": ZONE,
        "key": key,
        "resourceNamespace": "default",
        "resolvedFQDN": format!("{fqdn}."),
        "resolvedZone": format!("{ZONE}."),
        "config": config,
    }))
    .unwrap()
}

fn challenge(key: &str) -> Challenge {
    request(NAME, key, json!({ "secretRef": SECRET }))
}

/// The message of an error and of all its causes.
fn chain(error: &SolveError) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

#[tokio::test]
async fn keeps_one_challenge_record_per_value_with_the_rest_api() {
    let (_cluster, netcup, solver) = rest_setup().await;
    let [one, two] = ["one", "two"].map(challenge);

    for challenge in [&one, &two, &one] {
        solver.present(challenge).await.unwrap();
    }
    let record = |value: &str| (7, "@".to_owned(), value.to_owned());
    assert_eq!(netcup.challenges(), [record("one"), record("two")]);

    solver.clean_up(&one).await.unwrap();
    solver.clean_up(&one).await.unwrap();
    assert_eq!(netcup.challenges(), [record("two")]);
}

#[tokio::test]
async fn names_the_record_relative_to_the_domain() {
    let (_cluster, netcup, solver) = rest_setup().await;
    let below = request(
        "_acme-challenge.a.b.example.com",
        "v",
        json!({ "secretRef": SECRET }),
    );

    solver.present(&below).await.unwrap();

    assert_eq!(netcup.challenges()[0].1, "a.b");
}

#[tokio::test]
async fn says_why_the_rest_api_cannot_be_used() {
    let (_cluster, netcup, solver) = rest_setup().await;
    let cases = [
        ("validation.example.com", "not an _acme-challenge record"),
        ("_acme-challenge.legacy.org", "is not managed through it"),
        (
            "_acme-challenge.unknown.net",
            "unable to find a netcup domain",
        ),
    ];

    for (fqdn, want) in cases {
        let challenge = request(fqdn, "v", json!({ "secretRef": SECRET }));
        let error = chain(&solver.present(&challenge).await.unwrap_err());
        assert!(error.starts_with("netcup REST API: "), "{error}");
        assert!(error.contains(want), "{error}");
    }
    assert!(netcup.challenges().is_empty());
}

#[tokio::test]
async fn explains_a_rejected_key_by_its_length() {
    let key = "k".repeat(50);
    let cluster = rest_secret(&key).await;
    let netcup = FakeRest::start(KEY, &ZONES).await;
    let solver = solver(&cluster, &netcup.endpoint());

    let error = chain(&solver.present(&challenge("v")).await.unwrap_err());

    assert!(error.contains("the API key was rejected"), "{error}");
    assert!(error.contains("50 characters"), "{error}");
    assert!(!error.contains(&key), "{error}");
}

#[tokio::test]
async fn keeps_one_txt_record_per_value_with_the_legacy_api() {
    let (_cluster, netcup, solver) = legacy_setup().await;
    netcup.seed(HOST, "CNAME", "one");
    netcup.seed("www", "TXT", "one");
    let [one, two] = ["one", "two"].map(challenge);

    for challenge in [&one, &two, &one] {
        solver.present(challenge).await.unwrap();
    }
    assert_eq!(netcup.records().len(), 4);
    assert_eq!(netcup.updates(), 2);

    solver.clean_up(&one).await.unwrap();
    solver.clean_up(&one).await.unwrap();

    let record =
        |host: &str, kind: &str, value: &str| (host.to_owned(), kind.to_owned(), value.to_owned());
    assert_eq!(
        netcup.records(),
        [
            record(HOST, "CNAME", "one"),
            record("www", "TXT", "one"),
            record(HOST, "TXT", "two"),
        ]
    );
    assert_eq!(netcup.updates(), 3);
    assert!(netcup.logged_out());
}

#[tokio::test]
async fn presents_in_a_zone_without_records() {
    let (_cluster, netcup, solver) = legacy_setup().await;

    solver.clean_up(&challenge("v")).await.unwrap();
    solver.present(&challenge("v")).await.unwrap();

    assert_eq!(netcup.records().len(), 1);
}

#[tokio::test]
async fn logs_out_after_a_failed_call() {
    let (_cluster, netcup, solver) = legacy_setup().await;
    let elsewhere = request(
        "_acme-challenge.other.org",
        "v",
        json!({ "secretRef": SECRET }),
    );

    let error = chain(&solver.present(&elsewhere).await.unwrap_err());

    assert!(error.starts_with("legacy netcup CCP API: "), "{error}");
    assert!(error.contains("4003"), "{error}");
    assert!(netcup.logged_out());
}

#[tokio::test]
async fn reports_a_failed_login_without_the_credentials() {
    let wrong = random_password();
    let cluster = legacy_secret(&wrong).await;
    let netcup = FakeCcp::start(KEY, ZONE).await;
    let solver = solver(&cluster, &netcup.endpoint());

    let error = chain(&solver.present(&challenge("v")).await.unwrap_err());

    assert!(error.contains("unable to login"), "{error}");
    assert!(!error.contains(&wrong), "{error}");
    assert!(!error.contains(KEY), "{error}");
}

#[tokio::test]
async fn takes_the_last_two_labels_for_the_domain_of_the_legacy_api() {
    let (_cluster, netcup, solver) = legacy_setup().await;
    let below = request(
        "_acme-challenge.www.example.com",
        "v",
        json!({ "secretRef": SECRET }),
    );
    let apex = request("example.com", "v", json!({ "secretRef": SECRET }));

    solver.present(&below).await.unwrap();
    let error = chain(&solver.present(&apex).await.unwrap_err());

    assert_eq!(netcup.records()[0].0, "_acme-challenge.www");
    assert!(error.contains("unable to parse"), "{error}");
}

#[tokio::test]
async fn reads_the_secret_from_the_namespace_that_the_issuer_names() {
    let cluster = cluster("other", &[("api-key", KEY)]).await;
    let netcup = FakeRest::start(KEY, &ZONES).await;
    let solver = solver(&cluster, &netcup.endpoint());
    let named = request(
        NAME,
        "v",
        json!({ "secretRef": SECRET, "secretNamespace": "other" }),
    );

    solver.present(&named).await.unwrap();
    let error = solver.present(&challenge("v")).await.unwrap_err();

    assert_eq!(
        error.to_string(),
        format!("unable to get secret 'default/{SECRET}'")
    );
}

#[tokio::test]
async fn says_what_is_wrong_with_the_secret_or_the_config() {
    let cases: [(&[(&str, &str)], &str); 4] = [
        (&[], "it has no 'api-key'"),
        (
            &[("api-key", KEY), ("customer-number", "1")],
            "no 'api-password'",
        ),
        (
            &[("api-key", KEY), ("api-password", "p")],
            "no 'customer-number'",
        ),
        (
            &[
                ("api-key", KEY),
                ("customer-number", "x1"),
                ("api-password", "p"),
            ],
            "is not a number",
        ),
    ];
    for (data, want) in cases {
        let cluster = cluster("default", data).await;
        let solver = solver(&cluster, "http://127.0.0.1:9");

        let error = chain(&solver.present(&challenge("v")).await.unwrap_err());

        assert!(error.starts_with("secret 'default/"), "{error}");
        assert!(error.contains(want), "{error}");
    }

    let cluster = cluster("default", &[]).await;
    let solver = solver(&cluster, "http://127.0.0.1:9");
    for (config, want) in [
        (Value::Null, "no secretRef"),
        (json!({ "secretRef": 1 }), "error decoding solver config"),
    ] {
        let error = solver.present(&request(NAME, "v", config)).await;
        assert!(error.unwrap_err().to_string().contains(want), "{want}");
    }
}

#[test]
fn is_named_netcup() {
    let _ = aws_lc_rs::default_provider().install_default();
    let config = KubeConfig::new("http://127.0.0.1:9".parse().unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _entered = runtime.enter();
    let solver = NetcupSolver::new(Client::try_from(config).unwrap()).unwrap();

    assert_eq!(solver.name(), "netcup");
}

/// Presents and cleans up a record at the real REST API. Run it with `cargo test -- --ignored`,
/// with a REST API key in `NETCUP_API_KEY` and a domain of yours in `NETCUP_TEST_DOMAIN`.
#[tokio::test]
#[ignore = "changes records at netcup"]
async fn solves_a_challenge_at_netcup() {
    let key = env::var("NETCUP_API_KEY").unwrap();
    let domain = env::var("NETCUP_TEST_DOMAIN").unwrap();
    let name = format!("_acme-challenge.cert-manager-itest.{domain}");
    let cluster = rest_secret(&key).await;
    let solver = solver(&cluster, netcup::rest::ENDPOINT);
    let challenge = request(&name, "webhook-test", json!({ "secretRef": SECRET }));

    solver.present(&challenge).await.unwrap();
    solver.clean_up(&challenge).await.unwrap();
}

/// An API that answers every call in the same way.
async fn answering(answer: ResponseTemplate) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(matchers::any())
        .respond_with(answer)
        .mount(&server)
        .await;
    server
}

/// The message of presenting a challenge to an API that always gives `answer`.
async fn refusal(cluster: &MockServer, answer: ResponseTemplate) -> String {
    let netcup = answering(answer).await;
    let solver = solver(cluster, &netcup.uri());
    chain(&solver.present(&challenge("v")).await.unwrap_err())
}

#[tokio::test]
async fn reports_answers_of_the_rest_api_that_are_no_success() {
    let cluster = rest_secret(KEY).await;
    let cases = [
        (ResponseTemplate::new(503), "netcup returned HTTP 503"),
        (
            ResponseTemplate::new(200).set_body_string("<html>"),
            "cannot decode the answer of netcup (HTTP 200)",
        ),
        (
            ResponseTemplate::new(500).set_body_json(json!({ "success": false })),
            "netcup returned HTTP 500",
        ),
        (ResponseTemplate::new(200), "no domain of this account owns"),
        (
            ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "result": [{ "id": 1, "fqdn": "other.org", "isDnsManaged": true }],
            })),
            "does not lie in the zone 'other.org'",
        ),
    ];

    for (answer, want) in cases {
        let error = refusal(&cluster, answer).await;
        assert!(error.contains(want), "{error}");
    }
}

#[tokio::test]
async fn reports_answers_of_the_legacy_api_that_are_no_success() {
    let cluster = legacy_secret(&PASSWORD).await;
    let cases = [
        (ResponseTemplate::new(502), "netcup returned HTTP 502"),
        (
            ResponseTemplate::new(200).set_body_string("<html>"),
            "cannot decode the answer of netcup (HTTP 200)",
        ),
        (
            ResponseTemplate::new(200)
                .set_body_json(json!({ "status": "success", "responsedata": "" })),
            "cannot decode the answer of netcup (HTTP 200)",
        ),
    ];

    for (answer, want) in cases {
        let error = refusal(&cluster, answer).await;
        assert!(error.contains("unable to login"), "{error}");
        assert!(error.contains(want), "{error}");
    }
}

/// Answers every call of the legacy API but the logout.
struct NoLogout;

impl Respond for NoLogout {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let call: Value = serde_json::from_slice(&request.body).unwrap();
        if call["action"] == "logout" {
            return ResponseTemplate::new(500);
        }
        ResponseTemplate::new(200).set_body_json(json!({
            "status": "success",
            "responsedata": { "apisessionid": "s", "dnsrecords": [] },
        }))
    }
}

#[tokio::test]
async fn keeps_the_change_if_the_logout_fails() {
    let cluster = legacy_secret(&PASSWORD).await;
    let netcup = MockServer::start().await;
    Mock::given(matchers::any())
        .respond_with(NoLogout)
        .mount(&netcup)
        .await;
    let solver = solver(&cluster, &netcup.uri());

    solver.present(&challenge("v")).await.unwrap();
}

#[test]
fn guesses_the_kind_of_a_key_from_its_length() {
    assert!(half_set_hint(&"k".repeat(64)).contains("looks like a REST API key"));
    assert!(half_set_hint(&"k".repeat(50)).contains("looks like a legacy CCP API key"));
    assert!(half_set_hint("k").contains("remove both"));
}

#[test]
fn does_not_ask_to_remove_keys_after_a_rejection() {
    assert!(rejected_key_hint(&"k".repeat(50)).contains("looks like a legacy CCP API key"));
    for length in [1, 50, 64] {
        let hint = rejected_key_hint(&"k".repeat(length));
        assert!(!hint.contains("remove"), "{hint}");
    }
}

#[tokio::test]
async fn takes_the_longest_domain_that_the_account_has() {
    let cluster = rest_secret(KEY).await;
    let zone = |id, fqdn| Zone {
        id,
        fqdn,
        managed: true,
    };
    let zones = [
        zone(1, "example.co.uk"),
        zone(2, "sub.example.co.uk"),
        zone(3, "co.uk"),
    ];
    let netcup = FakeRest::start(KEY, &zones).await;
    let solver = solver(&cluster, &netcup.endpoint());

    for name in ["a.sub.example.co.uk", "a.example.co.uk"] {
        let name = format!("_acme-challenge.{name}");
        let challenge = request(&name, "v", json!({ "secretRef": SECRET }));
        solver.present(&challenge).await.unwrap();
    }

    let record = |id| (id, "a".to_owned(), "v".to_owned());
    assert_eq!(netcup.challenges(), [record(2), record(1)]);
}

#[tokio::test]
async fn sends_what_the_go_client_sent() {
    let cluster = legacy_secret(&PASSWORD).await;
    let netcup = answering(ResponseTemplate::new(503)).await;
    let solver = solver(&cluster, &netcup.uri());

    solver.present(&challenge("v")).await.unwrap_err();

    let login = &netcup.received_requests().await.unwrap()[0];
    let agent = login.headers["user-agent"].to_str().unwrap();
    assert!(agent.starts_with("cert-manager-webhook-netcup/"), "{agent}");
    let call: Value = serde_json::from_slice(&login.body).unwrap();
    assert_eq!(call["param"]["clientrequestid"], "");
}
