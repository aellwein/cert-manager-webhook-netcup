//! Decodes what the APIs answer. It uses nothing else of the crate, so that the fuzz targets in
//! `fuzz/` can include this file.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

/// A domain of the account, as the REST API lists it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Domain {
    /// What the other endpoints call the domain by.
    pub id: i64,
    pub fqdn: String,
    /// Whether the DNS of the domain can be changed through the REST API.
    #[serde(default)]
    pub is_dns_managed: bool,
}

/// One reason of the REST API for refusing.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Message {
    pub code: String,
    pub message: String,
}

/// An ACME challenge record of the REST API.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct AcmeChallenge {
    /// The name relative to the domain without the `_acme-challenge` prefix, or `@`.
    pub scope: String,
    pub fqdn: String,
    pub value: String,
    /// netcup's state of deployment. `deployed` does not mean that the nameservers answer it yet.
    pub status: String,
}

/// A version of the zone of a domain. Records are read and changed within one, and committing it
/// publishes the changes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Revision {
    pub identifier: String,
    pub created_at: String,
    pub modified_at: String,
    pub state: String,
    /// The serial of the zone, if the revision has one.
    pub serial: Option<i64>,
}

/// A DNS record within a revision.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct DnsRecord {
    pub identifier: String,
    /// Relative to the domain, or `@`.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub rdata: String,
    /// `None` if the record has none of its own.
    pub ttl: Option<i64>,
    /// Whether the record cannot be changed.
    pub immutable: bool,
}

/// The types of records that can be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Caa,
    Cname,
    Ds,
    Mx,
    Ns,
    Openpgpkey,
    Srv,
    Smimea,
    Sshfp,
    Tlsa,
    Txt,
}

/// A record to be created or deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordInput {
    /// Relative to the domain: `@` for the domain itself, `*` as a wildcard label.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: RecordType,
    /// In zone file format, such as `10 mail.example.com.` for an MX record.
    pub rdata: String,
    pub ttl: u32,
}

/// Deletions and creations of records that are applied in one call.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSet {
    /// Publishes the changes without a separate commit.
    pub auto_commit: bool,
    /// Passed on to netcup, whose specification does not say what it does.
    pub strict: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub create: Vec<RecordInput>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub delete: Vec<RecordInput>,
}

/// How a listing is sorted and cut into pages.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub sort: Option<Sort>,
    pub pagination: Option<Pagination>,
}

/// The order of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(default)]
pub struct Sort {
    pub field: String,
    /// `asc` or `desc`.
    pub direction: String,
}

/// Where a page is within a listing. What netcup leaves out, such as the next page of the last
/// one, is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Pagination {
    pub page: u32,
    pub per_page: u32,
    pub total_entries: u32,
    pub previous_page: u32,
    pub next_page: u32,
    pub last_page: u32,
}

/// The data of a DNS zone, as the legacy API has it. The times are numbers written as text.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsZone {
    pub name: String,
    pub ttl: String,
    pub serial: String,
    pub refresh: String,
    pub retry: String,
    pub expire: String,
    #[serde(rename = "dnssecstatus")]
    pub dnssec: bool,
}

/// What the REST API wraps its answers in.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Envelope {
    pub success: bool,
    pub errors: Option<Vec<Message>>,
    /// Only listings have it.
    pub meta: Option<Meta>,
    pub result: Value,
}

/// What the legacy API wraps its answers in.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LegacyReply {
    pub status: String,
    #[serde(rename = "statuscode")]
    pub code: i64,
    #[serde(rename = "shortmessage")]
    pub short: String,
    #[serde(rename = "longmessage")]
    pub long: String,
    /// An empty string if there is nothing to say.
    #[serde(rename = "responsedata")]
    pub data: Value,
}

/// A DNS record of the legacy API.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// Empty for a record that is to be added.
    pub id: String,
    /// Relative to the domain.
    pub hostname: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub priority: String,
    /// The value, for a TXT record.
    pub destination: String,
    /// Set on a record that is to be deleted.
    #[serde(rename = "deleterecord")]
    pub delete: bool,
    pub state: String,
}

#[derive(Deserialize)]
struct Records {
    #[serde(default)]
    dnsrecords: Vec<Record>,
}

#[derive(Deserialize)]
struct Login {
    apisessionid: String,
}

/// Removes the members that are `null`, at any depth. netcup's answers are read as the Go client
/// read them, for which `null` is the same as absent.
fn without_nulls(mut value: Value) -> Value {
    match &mut value {
        Value::Object(members) => {
            members.retain(|_, member| !member.is_null());
            for member in members.values_mut() {
                *member = without_nulls(member.take());
            }
        }
        Value::Array(items) => {
            for item in items {
                *item = without_nulls(item.take());
            }
        }
        _ => {}
    }
    value
}

/// The envelope of an answer of the REST API.
pub fn envelope(body: &[u8]) -> Result<Envelope, serde_json::Error> {
    Envelope::deserialize(without_nulls(serde_json::from_slice(body)?))
}

/// A list in the result of an envelope, which is empty if there is no result.
pub fn list<T: DeserializeOwned>(result: Value) -> Result<Vec<T>, serde_json::Error> {
    Ok(Option::<Vec<T>>::deserialize(result)?.unwrap_or_default())
}

/// The supported record types in the result of an envelope.
pub fn record_types(result: Value) -> Result<Vec<String>, serde_json::Error> {
    #[derive(Deserialize)]
    struct RecordTypes {
        #[serde(default, rename = "type")]
        kinds: Vec<String>,
    }
    RecordTypes::deserialize(result).map(|types| types.kinds)
}

/// The envelope of an answer of the legacy API.
pub fn legacy_reply(body: &[u8]) -> Result<LegacyReply, serde_json::Error> {
    LegacyReply::deserialize(without_nulls(serde_json::from_slice(body)?))
}

/// The session in the answer to a login.
pub fn session(data: Value) -> Result<String, serde_json::Error> {
    Login::deserialize(data).map(|login| login.apisessionid)
}

/// The zone in the data of a reply.
pub fn zone(data: Value) -> Result<DnsZone, serde_json::Error> {
    DnsZone::deserialize(data)
}

/// The records in the data of a reply.
pub fn records(data: Value) -> Result<Vec<Record>, serde_json::Error> {
    Records::deserialize(data).map(|records| records.dnsrecords)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_the_answers_of_the_rest_api() {
        let found = envelope(
            br#"{"success":true,"result":[{"id":1,"fqdn":"example.com","isDnsManaged":true}]}"#,
        )
        .unwrap();
        assert!(found.success);
        assert_eq!(list::<Domain>(found.result).unwrap()[0].fqdn, "example.com");

        let refused =
            envelope(br#"{"success":false,"errors":[{"code":"c","message":"m"}],"result":null}"#)
                .unwrap();
        assert!(!refused.success);
        assert_eq!(refused.errors.unwrap()[0].code, "c");
        assert!(list::<Domain>(refused.result).unwrap().is_empty());
    }

    #[test]
    fn reads_the_answers_of_the_legacy_api() {
        let login = legacy_reply(
            br#"{"status":"success","statuscode":2000,"responsedata":{"apisessionid":"s"}}"#,
        )
        .unwrap();
        assert_eq!(session(login.data).unwrap(), "s");

        let failed =
            legacy_reply(br#"{"status":"error","statuscode":4013,"responsedata":""}"#).unwrap();
        assert_eq!((failed.status.as_str(), failed.code), ("error", 4013));

        let data = json!({ "dnsrecords": [{ "id": "1", "type": "TXT", "deleterecord": false }] });
        assert_eq!(records(data).unwrap()[0].kind, "TXT");
    }

    #[test]
    fn reads_revisions_records_and_zones() {
        let revisions = list::<Revision>(json!([{ "identifier": "r", "serial": 7 }])).unwrap();
        assert_eq!(revisions[0].serial, Some(7));
        let records = list::<DnsRecord>(json!([{ "type": "MX", "ttl": 60 }])).unwrap();
        assert_eq!((records[0].kind.as_str(), records[0].ttl), ("MX", Some(60)));
        assert_eq!(record_types(json!({ "type": ["A"] })).unwrap(), ["A"]);
        let zone = zone(json!({ "name": "a.b", "dnssecstatus": true })).unwrap();
        assert!(zone.dnssec);
    }

    #[test]
    fn takes_null_for_absent() {
        let found = envelope(
            br#"{"success":true,"errors":null,"result":[{"id":1,"fqdn":"a.b","isDnsManaged":null}]}"#,
        )
        .unwrap();
        assert!(!list::<Domain>(found.result).unwrap()[0].is_dns_managed);

        let reply = legacy_reply(
            br#"{"status":"success","longmessage":null,"responsedata":{"dnsrecords":
                [{"id":"1","priority":null}]}}"#,
        )
        .unwrap();
        assert_eq!(records(reply.data).unwrap()[0].priority, "");

        let none = legacy_reply(br#"{"status":"success","responsedata":{"dnsrecords":null}}"#);
        assert!(records(none.unwrap().data).unwrap().is_empty());
    }

    #[test]
    fn refuses_what_is_no_answer() {
        let bodies: [&[u8]; 3] = [b"<html>502 Bad Gateway</html>", b"", b"not json"];

        for body in bodies {
            assert!(envelope(body).is_err());
            assert!(legacy_reply(body).is_err());
        }
        assert!(session(json!([1, 2, 3])).is_err());
        assert!(records(Value::Null).is_err());
    }
}
