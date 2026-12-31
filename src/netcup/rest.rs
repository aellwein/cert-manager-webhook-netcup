//! The ACME endpoints of the netcup REST API, and the lookup of domains they need.

use reqwest::{Method, Url, header};
use serde::Serialize;
use serde_json::Value;

use super::{
    NetcupError, excerpt, read_body,
    wire::{self, Domain},
};

/// The base URL of the REST API.
pub const ENDPOINT: &str = "https://api.netcup.com/v1";

#[derive(Serialize)]
struct NewChallenge<'a> {
    scope: &'a str,
    value: &'a str,
}

/// The API as seen with one key.
pub struct Rest<'a> {
    http: &'a reqwest::Client,
    endpoint: &'a Url,
    key: &'a str,
}

impl<'a> Rest<'a> {
    /// `endpoint` is [`ENDPOINT`], except in tests.
    pub fn new(http: &'a reqwest::Client, endpoint: &'a Url, key: &'a str) -> Self {
        Self {
            http,
            endpoint,
            key,
        }
    }

    /// The domain of the account that `name` is in. Labels are cut from the left until netcup
    /// knows what is left.
    pub async fn resolve_domain(&self, name: &str) -> Result<Domain, NetcupError> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let mut rest = name;
        while rest.starts_with('_') {
            let Some((_, parent)) = rest.split_once('.') else {
                break;
            };
            rest = parent;
        }
        while let Some((_, parent)) = rest.split_once('.') {
            match self.domains(rest).await {
                Ok(domains) => {
                    if let Some(domain) = domains.into_iter().next() {
                        return Ok(domain);
                    }
                }
                Err(error) if error.is_not_found() => {}
                Err(error) => return Err(error),
            }
            rest = parent;
        }
        Err(NetcupError::NoDomain(name.to_owned()))
    }

    /// The domains of the account with exactly this name.
    async fn domains(&self, fqdn: &str) -> Result<Vec<Domain>, NetcupError> {
        let mut url = self.url(&["domain"])?;
        url.query_pairs_mut().append_pair("fqdn", fqdn);
        let (status, result) = self.send(Method::GET, url, None::<&()>).await?;
        wire::domains(result).map_err(|source| NetcupError::Decode {
            status,
            body: String::new(),
            source,
        })
    }

    /// Adds a challenge record. netcup takes one that is there already.
    pub async fn add_challenge(
        &self,
        domain: i64,
        scope: &str,
        value: &str,
    ) -> Result<(), NetcupError> {
        let url = self.url(&["domain", &domain.to_string(), "acme", "challenge"])?;
        let challenge = NewChallenge { scope, value };
        self.send(Method::POST, url, Some(&challenge)).await?;
        Ok(())
    }

    /// Removes the challenge record with this value. One that is not there is not an error.
    pub async fn delete_challenge(
        &self,
        domain: i64,
        scope: &str,
        value: &str,
    ) -> Result<(), NetcupError> {
        let domain = domain.to_string();
        let url = self.url(&["domain", &domain, "acme", "challenge", scope, value])?;
        match self.send(Method::DELETE, url, None::<&()>).await {
            Err(error) if error.is_not_found() => Ok(()),
            sent => sent.map(|_| ()),
        }
    }

    /// The endpoint followed by `segments`, each escaped.
    fn url(&self, segments: &[&str]) -> Result<Url, NetcupError> {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .map_err(|()| NetcupError::Endpoint(self.endpoint.to_string()))?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    /// The status and the result of a call. An answer without a body has no result.
    async fn send(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<(u16, Value), NetcupError> {
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(self.key)
            .header(header::ACCEPT, "application/json");
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        let response = request.send().await?;
        let status = response.status();
        let body = read_body(response).await?;
        let status_code = status.as_u16();
        if body.trim_ascii().is_empty() {
            return if status.is_client_error() || status.is_server_error() {
                Err(NetcupError::Refused {
                    status: status_code,
                    errors: Vec::new(),
                })
            } else {
                Ok((status_code, Value::Null))
            };
        }
        let envelope = wire::envelope(&body).map_err(|source| NetcupError::Decode {
            status: status_code,
            body: excerpt(&body, &[self.key]),
            source,
        })?;
        if !envelope.success {
            return Err(NetcupError::Refused {
                status: status_code,
                errors: envelope.errors.unwrap_or_default(),
            });
        }
        Ok((status_code, envelope.result))
    }
}
