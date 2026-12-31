//! The netcup REST API, as `https://api.netcup.com/v1/openapi.json` describes it.

mod dns;
#[cfg(test)]
mod tests;

use reqwest::{Method, Url, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{
    NetcupError, excerpt, read_body,
    wire::{self, AcmeChallenge, Domain, Envelope},
};

pub use self::dns::{Direction, DomainListOptions, ListOptions, Page};

/// The base URL of the REST API.
pub const ENDPOINT: &str = "https://api.netcup.com/v1";

/// The label that netcup puts in front of the scope of a challenge, so a challenge name has it.
pub const CHALLENGE_PREFIX: &str = "_acme-challenge.";

/// The scope of a challenge record: its name relative to the domain without
/// [`CHALLENGE_PREFIX`], or `@` for the domain itself. `None` if `fqdn` lacks the prefix or does
/// not lie in `zone`. A trailing dot on either is ignored.
pub fn acme_scope<'a>(fqdn: &'a str, zone: &str) -> Option<&'a str> {
    let name = fqdn
        .strip_suffix('.')
        .unwrap_or(fqdn)
        .strip_prefix(CHALLENGE_PREFIX)?;
    let zone = zone.strip_suffix('.').unwrap_or(zone);
    if name == zone {
        return Some("@");
    }
    name.strip_suffix(zone)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|scope| !scope.is_empty())
}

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

    /// The domains of the account with exactly this name. One that the account does not have is
    /// an error for which [`NetcupError::is_not_found`] holds.
    pub async fn domains(&self, fqdn: &str) -> Result<Vec<Domain>, NetcupError> {
        let mut url = self.url(&["domain"])?;
        url.query_pairs_mut().append_pair("fqdn", fqdn);
        self.fetch_list(Method::GET, url, None::<&()>).await
    }

    /// The challenge records of a domain.
    pub async fn challenges(&self, domain: i64) -> Result<Vec<AcmeChallenge>, NetcupError> {
        let url = self.url(&["domain", &domain.to_string(), "acme", "challenge"])?;
        self.fetch_list(Method::GET, url, None::<&()>).await
    }

    /// The challenge record with this scope and value. One that is not there is an error for
    /// which [`NetcupError::is_not_found`] holds.
    pub async fn challenge(
        &self,
        domain: i64,
        scope: &str,
        value: &str,
    ) -> Result<Vec<AcmeChallenge>, NetcupError> {
        let url = self.challenge_url(domain, scope, value)?;
        self.fetch_list(Method::GET, url, None::<&()>).await
    }

    /// Adds a challenge record. netcup takes one that is there already. The value must be the
    /// digest of an ACME key authorization.
    pub async fn add_challenge(
        &self,
        domain: i64,
        scope: &str,
        value: &str,
    ) -> Result<Vec<AcmeChallenge>, NetcupError> {
        let url = self.url(&["domain", &domain.to_string(), "acme", "challenge"])?;
        let challenge = NewChallenge { scope, value };
        self.fetch_list(Method::POST, url, Some(&challenge)).await
    }

    /// Removes the challenge record with this value. One that is not there is not an error.
    pub async fn delete_challenge(
        &self,
        domain: i64,
        scope: &str,
        value: &str,
    ) -> Result<(), NetcupError> {
        let url = self.challenge_url(domain, scope, value)?;
        match self.send(Method::DELETE, url, None::<&()>).await {
            Err(error) if error.is_not_found() => Ok(()),
            sent => sent.map(|_| ()),
        }
    }

    /// The URL of one challenge record.
    fn challenge_url(&self, domain: i64, scope: &str, value: &str) -> Result<Url, NetcupError> {
        let domain = domain.to_string();
        self.url(&["domain", &domain, "acme", "challenge", scope, value])
    }

    /// A call whose result is a list.
    async fn fetch_list<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<Vec<T>, NetcupError> {
        let (status, envelope) = self.send(method, url, payload).await?;
        wire::list(envelope.result).map_err(undecodable(status))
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

    /// Makes a call and returns the status, the body and whether the status is an error.
    async fn exchange(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<(u16, bool, Vec<u8>), NetcupError> {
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
        let failed = status.is_client_error() || status.is_server_error();
        Ok((status.as_u16(), failed, read_body(response).await?))
    }

    /// The status and the envelope of a call. An answer without a body has an empty one.
    async fn send(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<(u16, Envelope), NetcupError> {
        let (status, failed, body) = self.exchange(method, url, payload).await?;
        if body.trim_ascii().is_empty() {
            return if failed {
                Err(NetcupError::Refused {
                    status,
                    errors: Vec::new(),
                })
            } else {
                Ok((status, Envelope::default()))
            };
        }
        let envelope = wire::envelope(&body).map_err(|source| NetcupError::Decode {
            status,
            body: excerpt(&body, &[self.key]),
            source,
        })?;
        if !envelope.success {
            return Err(NetcupError::Refused {
                status,
                errors: envelope.errors.unwrap_or_default(),
            });
        }
        Ok((status, envelope))
    }
}

/// The error for a result that is not what the call should give.
fn undecodable(status: u16) -> impl FnOnce(serde_json::Error) -> NetcupError {
    move |source| NetcupError::Decode {
        status,
        body: String::new(),
        source,
    }
}
