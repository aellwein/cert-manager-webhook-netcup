//! Every call against a server that expects its method, path and body.

use std::slice;

use reqwest::Url;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

use super::{Direction, DomainListOptions, ListOptions, Rest, acme_scope};
use crate::netcup::{
    NetcupError, test_client,
    wire::{ChangeSet, RecordInput, RecordType},
};

const KEY: &str = "fake-netcup-key-for-offline-tests";

/// A server that answers one call with `result`, and fails the test if it is not made.
async fn expecting(verb: &str, path: &str, result: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(matchers::method(verb))
        .and(matchers::path(path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "success": true,
            "errors": [],
            "meta": { "pagination": { "page": 2, "perPage": 10, "totalEntries": 25 } },
            "result": result,
        })))
        .expect(1)
        .mount(&server)
        .await;
    server
}

fn input() -> RecordInput {
    RecordInput {
        name: "www".to_owned(),
        kind: RecordType::Aaaa,
        rdata: "::1".to_owned(),
        ttl: 60,
    }
}

/// Runs a call against a server that expects it.
macro_rules! against {
    ($verb:expr, $path:expr, $result:expr, |$api:ident| $call:expr) => {{
        let server = expecting($verb, $path, $result).await;
        let http = test_client();
        let endpoint: Url = server.uri().parse().unwrap();
        let $api = Rest::new(&http, &endpoint, KEY);
        let answer = $call.await.unwrap();
        let request = server.received_requests().await.unwrap().remove(0);
        (answer, request)
    }};
}

#[tokio::test]
async fn lists_domains_with_the_options() {
    let options = DomainListOptions {
        list: ListOptions {
            field: Some("fqdn".to_owned()),
            direction: Some(Direction::Descending),
            page: Some(2),
            per_page: Some(10),
        },
        fqdn: Some("example.com".to_owned()),
        domain_id: Some(7),
    };

    let (page, request) = against!("GET", "/domain", json!([]), |api| api
        .list_domains(&options));

    assert_eq!(
        request.url.query(),
        Some("field=fqdn&direction=desc&page=2&perPage=10&fqdn=example.com&domainId=7")
    );
    assert_eq!(page.meta.unwrap().pagination.unwrap().total_entries, 25);
}

#[tokio::test]
async fn reads_challenges_and_record_types() {
    let record = json!([{ "scope": "@", "value": "v", "status": "deployed" }]);
    let (all, _) = against!("GET", "/domain/7/acme/challenge", record.clone(), |api| api
        .challenges(7));
    let (one, _) = against!("GET", "/domain/7/acme/challenge/@/v", record, |api| api
        .challenge(7, "@", "v"));
    let (types, _) = against!("GET", "/dns/recordType", json!({ "type": ["A"] }), |api| {
        api.record_types()
    });

    assert_eq!(all, one);
    assert_eq!(all[0].status, "deployed");
    assert_eq!(types, ["A"]);
}

#[tokio::test]
async fn works_with_revisions() {
    let revision = json!({ "identifier": "r", "state": "draft", "serial": null });
    let base = "/domain/7/dns/revision";

    let (page, _) = against!("GET", base, json!([revision]), |api| api
        .revisions(7, &ListOptions::default()));
    let (created, _) = against!("POST", base, revision.clone(), |api| api.create_revision(7));
    let (read, _) = against!("GET", "/domain/7/dns/revision/r", revision.clone(), |api| {
        api.revision(7, "r")
    });
    let (committed, _) = against!(
        "POST",
        "/domain/7/dns/revision/r/commit",
        revision.clone(),
        |api| api.commit_revision(7, "r")
    );
    against!("DELETE", "/domain/7/dns/revision/r", json!(null), |api| api
        .delete_revision(7, "r"));

    assert_eq!(page.items, slice::from_ref(&created));
    assert_eq!(read, created);
    assert_eq!(committed.state, "draft");
}

#[tokio::test]
async fn works_with_records() {
    let record = json!({ "identifier": "x", "name": "www", "type": "AAAA", "ttl": null });
    let base = "/domain/7/dns/revision/r/record";

    let (page, _) = against!("GET", base, json!([record]), |api| api.records(7, "r"));
    let (read, _) = against!(
        "GET",
        "/domain/7/dns/revision/r/record/x",
        record.clone(),
        |api| api.record(7, "r", "x")
    );
    let (_, request) = against!("POST", base, record.clone(), |api| api.create_record(
        7,
        "r",
        &input()
    ));
    against!(
        "DELETE",
        "/domain/7/dns/revision/r/record/x",
        json!(null),
        |api| api.delete_record(7, "r", "x")
    );

    assert_eq!(page.items, [read]);
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({ "name": "www", "type": "AAAA", "rdata": "::1", "ttl": 60 })
    );
}

#[tokio::test]
async fn applies_change_sets() {
    let changes = ChangeSet {
        auto_commit: true,
        create: vec![input()],
        ..ChangeSet::default()
    };
    let revision = json!({ "identifier": "r" });

    let (_, to_zone) = against!("POST", "/domain/7/changeset", revision.clone(), |api| api
        .apply_changes(7, &changes));
    against!(
        "POST",
        "/domain/7/dns/revision/r/changeset",
        revision,
        |api| api.apply_revision_changes(7, "r", &changes)
    );

    let sent: Value = serde_json::from_slice(&to_zone.body).unwrap();
    assert_eq!(sent["autoCommit"], true);
    assert_eq!(sent["strict"], false);
    assert_eq!(sent["create"][0]["type"], "AAAA");
    assert!(sent.get("delete").is_none());
}

#[tokio::test]
async fn reads_the_specification_without_an_envelope() {
    let server = MockServer::start().await;
    let spec = json!({ "openapi": "3.0.0" });
    Mock::given(matchers::path("/openapi.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&spec))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let http = test_client();
    let endpoint: Url = server.uri().parse().unwrap();
    let api = Rest::new(&http, &endpoint, KEY);

    assert_eq!(api.openapi_spec().await.unwrap(), spec);
    let gone = api.openapi_spec().await.unwrap_err();
    assert!(
        matches!(gone, NetcupError::Refused { status: 404, .. }),
        "{gone}"
    );
}

#[test]
fn names_the_scope_of_a_challenge() {
    let scope = |fqdn| acme_scope(fqdn, "example.com.");

    assert_eq!(scope("_acme-challenge.example.com."), Some("@"));
    assert_eq!(scope("_acme-challenge.a.b.example.com"), Some("a.b"));
    assert_eq!(scope("www.example.com"), None);
    assert_eq!(scope("_acme-challenge.badexample.com"), None);
    assert_eq!(scope("_acme-challenge..example.com"), None);
}
