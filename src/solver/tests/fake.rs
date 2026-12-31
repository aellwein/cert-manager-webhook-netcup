//! In-memory stand-ins for both APIs of netcup, as far as the solver uses them.

use std::{
    hash::{BuildHasher, RandomState},
    sync::{Arc, LazyLock, Mutex},
};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::any};

use crate::netcup::wire::Record;

pub const CUSTOMER: i64 = 12345;
const SESSION: &str = "fake-session";

/// A password that is different every time, so that none is written in the code.
pub fn random_password() -> String {
    RandomState::new().hash_one(()).to_string()
}

/// The password of the account at the fake legacy API.
pub static PASSWORD: LazyLock<String> = LazyLock::new(random_password);

/// A domain the fake REST API knows.
#[derive(Clone, Copy)]
pub struct Zone {
    pub id: i64,
    pub fqdn: &'static str,
    pub managed: bool,
}

/// Domain, scope and value of a challenge record.
type Challenges = Arc<Mutex<Vec<(i64, String, String)>>>;

struct RestApi {
    key: String,
    zones: Vec<Zone>,
    challenges: Challenges,
}

fn envelope(status: u16, result: Value) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .set_body_json(json!({ "success": true, "errors": [], "result": result }))
}

fn refused(status: u16, code: &str, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({
        "success": false,
        "errors": [{ "code": code, "message": message }],
        "result": null,
    }))
}

fn not_found() -> ResponseTemplate {
    refused(404, "resourceDoesNotExist", "no such thing")
}

impl Respond for RestApi {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let authorization = request.headers.get("authorization");
        if authorization.and_then(|value| value.to_str().ok())
            != Some(&format!("Bearer {}", self.key))
        {
            // netcup answers a wrong key like this.
            return refused(400, "authenticationError", "invalid API key");
        }
        let path: Vec<&str> = request.url.path().trim_matches('/').split('/').collect();
        let mut challenges = self.challenges.lock().unwrap();
        match (request.method.as_str(), path.as_slice()) {
            ("GET", ["domain"]) => {
                let fqdn = request
                    .url
                    .query_pairs()
                    .find(|(name, _)| name == "fqdn")
                    .map(|(_, value)| value.into_owned());
                let found = self
                    .zones
                    .iter()
                    .find(|zone| Some(zone.fqdn) == fqdn.as_deref());
                found.map_or_else(not_found, |zone| {
                    envelope(
                        200,
                        json!([{ "id": zone.id, "fqdn": zone.fqdn, "isDnsManaged": zone.managed }]),
                    )
                })
            }
            ("POST", ["domain", id, "acme", "challenge"]) => {
                let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
                    return refused(400, "validationError", "invalid JSON body");
                };
                let text = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
                let record = (id.parse().unwrap(), text("scope"), text("value"));
                if !challenges.contains(&record) {
                    challenges.push(record);
                }
                envelope(201, json!([]))
            }
            ("DELETE", ["domain", id, "acme", "challenge", scope, value]) => {
                let record = (
                    id.parse().unwrap(),
                    (*scope).to_owned(),
                    (*value).to_owned(),
                );
                let before = challenges.len();
                challenges.retain(|other| *other != record);
                if challenges.len() == before {
                    not_found()
                } else {
                    ResponseTemplate::new(204)
                }
            }
            _ => not_found(),
        }
    }
}

pub struct FakeRest {
    server: MockServer,
    challenges: Challenges,
}

impl FakeRest {
    /// Accepts `key` and owns `zones`.
    pub async fn start(key: &str, zones: &[Zone]) -> Self {
        let server = MockServer::start().await;
        let challenges = Challenges::default();
        let api = RestApi {
            key: key.to_owned(),
            zones: zones.to_vec(),
            challenges: Arc::clone(&challenges),
        };
        Mock::given(any()).respond_with(api).mount(&server).await;
        Self { server, challenges }
    }

    pub fn endpoint(&self) -> String {
        self.server.uri()
    }

    /// Domain, scope and value of all challenge records.
    pub fn challenges(&self) -> Vec<(i64, String, String)> {
        self.challenges.lock().unwrap().clone()
    }
}

/// The records of the zone, and what was done to them.
#[derive(Default)]
struct Ccp {
    records: Vec<Record>,
    next_id: u32,
    updates: usize,
    logins: usize,
    logouts: usize,
}

struct CcpApi {
    key: String,
    zone: &'static str,
    ccp: Arc<Mutex<Ccp>>,
}

fn reply(status: &str, code: i64, data: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "status": status,
        "statuscode": code,
        "shortmessage": format!("code {code}"),
        "longmessage": "",
        "responsedata": data,
    }))
}

fn done(data: Value) -> ResponseTemplate {
    reply("success", 2000, data)
}

fn failed(code: i64) -> ResponseTemplate {
    reply("error", code, json!(""))
}

impl Respond for CcpApi {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let Ok(call) = serde_json::from_slice::<Value>(&request.body) else {
            return ResponseTemplate::new(400);
        };
        let param = &call["param"];
        let account =
            param["customernumber"] == json!(CUSTOMER) && param["apikey"] == json!(self.key);
        let session = account && param["apisessionid"] == json!(SESSION);
        let mut ccp = self.ccp.lock().unwrap();
        match call["action"].as_str().unwrap_or_default() {
            "login" if account && param["apipassword"] == json!(*PASSWORD) => {
                ccp.logins += 1;
                done(json!({ "apisessionid": SESSION }))
            }
            "login" => failed(4013),
            _ if !session => failed(4001),
            "logout" => {
                ccp.logouts += 1;
                done(json!(""))
            }
            _ if param["domainname"] != json!(self.zone) => failed(4003),
            // netcup answers a zone without records with an error.
            "infoDnsRecords" if ccp.records.is_empty() => failed(5029),
            "infoDnsRecords" => done(json!({ "dnsrecords": ccp.records })),
            "updateDnsRecords" => {
                let changes = param["dnsrecordset"]["dnsrecords"].clone();
                let Ok(changes) = serde_json::from_value::<Vec<Record>>(changes) else {
                    return failed(4004);
                };
                ccp.updates += 1;
                for mut change in changes {
                    if change.delete {
                        ccp.records.retain(|record| record.id != change.id);
                    } else {
                        ccp.next_id += 1;
                        change.id = ccp.next_id.to_string();
                        ccp.records.push(change);
                    }
                }
                done(json!({ "dnsrecords": ccp.records }))
            }
            _ => failed(4000),
        }
    }
}

pub struct FakeCcp {
    server: MockServer,
    ccp: Arc<Mutex<Ccp>>,
}

impl FakeCcp {
    /// The account [`CUSTOMER`] with `key` and [`struct@PASSWORD`], which owns `zone`.
    pub async fn start(key: &str, zone: &'static str) -> Self {
        let server = MockServer::start().await;
        let ccp = Arc::new(Mutex::new(Ccp::default()));
        let api = CcpApi {
            key: key.to_owned(),
            zone,
            ccp: Arc::clone(&ccp),
        };
        Mock::given(any()).respond_with(api).mount(&server).await;
        Self { server, ccp }
    }

    pub fn endpoint(&self) -> String {
        self.server.uri()
    }

    /// Stores a record as if it had been there before.
    pub fn seed(&self, hostname: &str, kind: &str, destination: &str) {
        let mut ccp = self.ccp.lock().unwrap();
        ccp.next_id += 1;
        let id = ccp.next_id.to_string();
        ccp.records.push(Record {
            id,
            hostname: hostname.to_owned(),
            kind: kind.to_owned(),
            destination: destination.to_owned(),
            ..Record::default()
        });
    }

    /// Host, type and value of all records.
    pub fn records(&self) -> Vec<(String, String, String)> {
        let ccp = self.ccp.lock().unwrap();
        ccp.records
            .iter()
            .map(|record| {
                (
                    record.hostname.clone(),
                    record.kind.clone(),
                    record.destination.clone(),
                )
            })
            .collect()
    }

    pub fn updates(&self) -> usize {
        self.ccp.lock().unwrap().updates
    }

    /// Whether every login was ended.
    pub fn logged_out(&self) -> bool {
        let ccp = self.ccp.lock().unwrap();
        ccp.logins == ccp.logouts
    }
}
