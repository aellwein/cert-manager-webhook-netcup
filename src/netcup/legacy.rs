//! The session based CCP API, as far as TXT records need it.

use reqwest::Url;
use serde::Serialize;
use serde_json::Value;

use super::{
    NetcupError, read_body,
    wire::{self, Record},
};

/// The URL of the CCP API, which all calls go to.
pub const ENDPOINT: &str = "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON";

/// What the API answers to the records of a zone that has none.
const NO_RECORDS: i64 = 5029;

/// What every call sends: the name of the operation and its parameters.
#[derive(Serialize)]
struct Call<P> {
    action: &'static str,
    param: P,
}

#[derive(Serialize)]
struct LoginParams<'a> {
    customernumber: i64,
    apikey: &'a str,
    apipassword: &'a str,
}

/// The parameters of the calls after the login.
#[derive(Serialize)]
struct SessionParams<'a> {
    customernumber: i64,
    apikey: &'a str,
    apisessionid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    domainname: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnsrecordset: Option<RecordSet<'a>>,
}

#[derive(Serialize)]
struct RecordSet<'a> {
    dnsrecords: &'a [Record],
}

/// The credentials of the API.
#[derive(Clone, Copy)]
pub struct Account<'a> {
    pub customer: i64,
    pub key: &'a str,
    pub password: &'a str,
}

/// A login, which [`Session::logout`] ends.
pub struct Session<'a> {
    http: &'a reqwest::Client,
    endpoint: &'a Url,
    account: Account<'a>,
    id: String,
}

/// Sends a call and returns the data of the reply.
async fn call(
    http: &reqwest::Client,
    endpoint: &Url,
    action: &'static str,
    param: impl Serialize,
) -> Result<Value, NetcupError> {
    let response = http
        .post(endpoint.clone())
        .json(&Call { action, param })
        .send()
        .await?;
    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        return Err(NetcupError::Http(status.as_u16()));
    }
    let body = read_body(response).await?;
    let reply = wire::legacy_reply(&body).map_err(|source| NetcupError::Decode {
        status: status.as_u16(),
        source,
    })?;
    if reply.status == "error" {
        return Err(NetcupError::Legacy {
            action,
            code: reply.code,
            short: reply.short,
            long: reply.long,
        });
    }
    Ok(reply.data)
}

/// An answer of HTTP 200 with data that cannot be decoded.
fn undecodable(source: serde_json::Error) -> NetcupError {
    NetcupError::Decode {
        status: 200,
        source,
    }
}

impl<'a> Session<'a> {
    /// Logs in. The session is good for the calls of one change.
    pub async fn login(
        http: &'a reqwest::Client,
        endpoint: &'a Url,
        account: Account<'a>,
    ) -> Result<Self, NetcupError> {
        let param = LoginParams {
            customernumber: account.customer,
            apikey: account.key,
            apipassword: account.password,
        };
        let data = call(http, endpoint, "login", param).await?;
        Ok(Self {
            http,
            endpoint,
            account,
            id: wire::session(data).map_err(undecodable)?,
        })
    }

    fn params<'b>(&'b self, domain: Option<&'b str>) -> SessionParams<'b> {
        SessionParams {
            customernumber: self.account.customer,
            apikey: self.account.key,
            apisessionid: &self.id,
            domainname: domain,
            dnsrecordset: None,
        }
    }

    /// All records of a domain.
    pub async fn records(&self, domain: &str) -> Result<Vec<Record>, NetcupError> {
        let param = self.params(Some(domain));
        match call(self.http, self.endpoint, "infoDnsRecords", param).await {
            Ok(data) => wire::records(data).map_err(undecodable),
            Err(NetcupError::Legacy {
                code: NO_RECORDS, ..
            }) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Adds, changes or deletes `records`. Others of the domain stay as they are.
    pub async fn update(&self, domain: &str, records: &[Record]) -> Result<(), NetcupError> {
        let param = SessionParams {
            dnsrecordset: Some(RecordSet {
                dnsrecords: records,
            }),
            ..self.params(Some(domain))
        };
        call(self.http, self.endpoint, "updateDnsRecords", param).await?;
        Ok(())
    }

    /// Ends the session.
    pub async fn logout(self) -> Result<(), NetcupError> {
        call(self.http, self.endpoint, "logout", self.params(None)).await?;
        Ok(())
    }
}
