//! The session based CCP API: the DNS zones of domains and their records.

#[cfg(test)]
mod tests;

use reqwest::Url;
use serde::Serialize;
use serde_json::Value;

use super::{
    NetcupError, excerpt, read_body,
    wire::{self, DnsZone, Record},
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
    clientrequestid: &'a str,
}

/// The parameters of the calls after the login.
#[derive(Serialize)]
struct SessionParams<'a> {
    customernumber: i64,
    apikey: &'a str,
    apisessionid: &'a str,
    clientrequestid: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    domainname: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnsrecordset: Option<RecordSet<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnszone: Option<&'a DnsZone>,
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
    /// Sent with every call for netcup's logs. It may be empty.
    pub request_id: &'a str,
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
    secrets: &[&str],
) -> Result<Value, NetcupError> {
    let response = http
        .post(endpoint.clone())
        .json(&Call { action, param })
        .send()
        .await?;
    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        return Err(NetcupError::Http {
            status: status.as_u16(),
            body: excerpt(&read_body(response).await?, secrets),
        });
    }
    let body = read_body(response).await?;
    let reply = wire::legacy_reply(&body).map_err(|source| NetcupError::Decode {
        status: status.as_u16(),
        body: excerpt(&body, secrets),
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
        body: String::new(),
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
            clientrequestid: account.request_id,
        };
        let secrets = [account.key, account.password];
        let data = call(http, endpoint, "login", param, &secrets).await?;
        Ok(Self {
            http,
            endpoint,
            account,
            id: wire::session(data).map_err(undecodable)?,
        })
    }

    /// What must not show up in an error message.
    fn secrets(&self) -> [&str; 3] {
        [self.account.key, self.account.password, &self.id]
    }

    fn params<'b>(&'b self, domain: Option<&'b str>) -> SessionParams<'b> {
        SessionParams {
            customernumber: self.account.customer,
            apikey: self.account.key,
            apisessionid: &self.id,
            clientrequestid: self.account.request_id,
            domainname: domain,
            dnsrecordset: None,
            dnszone: None,
        }
    }

    /// Makes a call within the session.
    async fn call(
        &self,
        action: &'static str,
        param: SessionParams<'_>,
    ) -> Result<Value, NetcupError> {
        call(self.http, self.endpoint, action, param, &self.secrets()).await
    }

    /// The data of the zone of a domain.
    pub async fn zone(&self, domain: &str) -> Result<DnsZone, NetcupError> {
        let param = self.params(Some(domain));
        let data = self.call("infoDnsZone", param).await?;
        wire::zone(data).map_err(undecodable)
    }

    /// Changes the data of a zone, and returns it as it is then.
    pub async fn update_zone(&self, domain: &str, zone: &DnsZone) -> Result<DnsZone, NetcupError> {
        let param = SessionParams {
            dnszone: Some(zone),
            ..self.params(Some(domain))
        };
        let data = self.call("updateDnsZone", param).await?;
        wire::zone(data).map_err(undecodable)
    }

    /// All records of a domain.
    pub async fn records(&self, domain: &str) -> Result<Vec<Record>, NetcupError> {
        let param = self.params(Some(domain));
        match self.call("infoDnsRecords", param).await {
            Ok(data) => wire::records(data).map_err(undecodable),
            Err(NetcupError::Legacy {
                code: NO_RECORDS, ..
            }) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// Adds, changes or deletes `records`, and returns those of the domain as they are then.
    /// Others of the domain stay as they are.
    pub async fn update_records(
        &self,
        domain: &str,
        records: &[Record],
    ) -> Result<Vec<Record>, NetcupError> {
        let param = SessionParams {
            dnsrecordset: Some(RecordSet {
                dnsrecords: records,
            }),
            ..self.params(Some(domain))
        };
        let data = self.call("updateDnsRecords", param).await?;
        wire::records(data).map_err(undecodable)
    }

    /// Ends the session.
    pub async fn logout(self) -> Result<(), NetcupError> {
        self.call("logout", self.params(None)).await?;
        Ok(())
    }
}
