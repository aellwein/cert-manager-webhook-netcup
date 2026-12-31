//! The calls that the solver does not make, against a server that answers them.

use std::{
    hash::{BuildHasher, RandomState},
    slice,
};

use reqwest::Url;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

use super::{Account, Session};
use crate::netcup::{test_client, wire::Record};

/// Answers a login, and the data of the zone or the records of it for the other calls.
struct Ccp;

impl Respond for Ccp {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let call: Value = serde_json::from_slice(&request.body).unwrap();
        let data = match call["action"].as_str().unwrap() {
            "login" => json!({ "apisessionid": "s" }),
            "infoDnsZone" => json!({ "name": "example.com", "ttl": "300", "dnssecstatus": true }),
            "updateDnsZone" => call["param"]["dnszone"].clone(),
            "updateDnsRecords" => call["param"]["dnsrecordset"].clone(),
            _ => json!(""),
        };
        ResponseTemplate::new(200)
            .set_body_json(json!({ "status": "success", "responsedata": data }))
    }
}

#[tokio::test]
async fn reads_and_changes_zones_and_records() {
    let server = MockServer::start().await;
    Mock::given(matchers::any())
        .respond_with(Ccp)
        .mount(&server)
        .await;
    let http = test_client();
    let endpoint: Url = server.uri().parse().unwrap();
    // Made up anew, so that no password is written in the code.
    let password = RandomState::new().hash_one(()).to_string();
    let account = Account {
        customer: 1,
        key: "k",
        password: &password,
        request_id: "id-1",
    };
    let session = Session::login(&http, &endpoint, account).await.unwrap();

    let mut zone = session.zone("example.com").await.unwrap();
    assert!(zone.dnssec);
    zone.ttl = "600".to_owned();
    let changed = session.update_zone("example.com", &zone).await.unwrap();
    assert_eq!(changed, zone);
    let record = Record {
        hostname: "www".to_owned(),
        ..Record::default()
    };
    let records = session
        .update_records("example.com", slice::from_ref(&record))
        .await
        .unwrap();
    assert_eq!(records, [record]);
    session.logout().await.unwrap();

    for request in server.received_requests().await.unwrap() {
        let call: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(call["param"]["clientrequestid"], "id-1", "{call}");
    }
}
