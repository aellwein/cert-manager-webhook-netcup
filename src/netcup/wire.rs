//! Decodes what the APIs answer. It uses nothing else of the crate, so that the fuzz targets in
//! `fuzz/` can include this file.

use serde::{Deserialize, Serialize};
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

/// What the REST API wraps its answers in.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Envelope {
    pub success: bool,
    pub errors: Option<Vec<Message>>,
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

/// The domains in the result of an envelope. There are none if it has no result.
pub fn domains(result: Value) -> Result<Vec<Domain>, serde_json::Error> {
    Ok(Option::<Vec<Domain>>::deserialize(result)?.unwrap_or_default())
}

/// The envelope of an answer of the legacy API.
pub fn legacy_reply(body: &[u8]) -> Result<LegacyReply, serde_json::Error> {
    LegacyReply::deserialize(without_nulls(serde_json::from_slice(body)?))
}

/// The session in the answer to a login.
pub fn session(data: Value) -> Result<String, serde_json::Error> {
    Login::deserialize(data).map(|login| login.apisessionid)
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
        assert_eq!(domains(found.result).unwrap()[0].fqdn, "example.com");

        let refused =
            envelope(br#"{"success":false,"errors":[{"code":"c","message":"m"}],"result":null}"#)
                .unwrap();
        assert!(!refused.success);
        assert_eq!(refused.errors.unwrap()[0].code, "c");
        assert!(domains(refused.result).unwrap().is_empty());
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
    fn takes_null_for_absent() {
        let found = envelope(
            br#"{"success":true,"errors":null,"result":[{"id":1,"fqdn":"a.b","isDnsManaged":null}]}"#,
        )
        .unwrap();
        assert!(!domains(found.result).unwrap()[0].is_dns_managed);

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
