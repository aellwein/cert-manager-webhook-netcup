//! The solver `netcup`: writes the value of each challenge to a TXT record of its own.

mod credentials;
mod legacy;
mod rest;

use cert_manager_webhook::{BoxError, Challenge, Solver};
use k8s_openapi::api::core::v1::Secret;
use kube::{Api, Client};
use reqwest::Url;
use serde::Deserialize;
use thiserror::Error;
use tracing::info;

use self::credentials::{Credentials, CredentialsError};
use crate::netcup::{self, NetcupError, legacy::Account};

/// The `config` of an issuer. A field that is empty counts as not set.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Config {
    secret_ref: String,
    secret_namespace: String,
}

/// Whether the record of a challenge is to be there.
#[derive(Debug, Clone, Copy)]
enum Change {
    Add,
    Remove,
}

/// Why a challenge could not be presented or cleaned up.
#[derive(Debug, Error)]
pub enum SolveError {
    #[error("error decoding solver config")]
    Config(#[from] serde_json::Error),
    #[error("the solver config has no secretRef")]
    NoSecretRef,
    #[error("unable to get secret '{secret}'")]
    Secret {
        secret: String,
        source: Box<kube::Error>,
    },
    #[error("secret '{secret}': {source}")]
    Credentials {
        secret: String,
        source: CredentialsError,
    },
    /// Nothing else is logged when a call fails, so this says which API it was.
    #[error("{api}: {source}")]
    Netcup {
        api: &'static str,
        source: StepError,
    },
}

/// Why a change of a record failed.
#[derive(Debug, Error)]
pub enum StepError {
    #[error("the API key was rejected. {hint}")]
    Key {
        hint: &'static str,
        source: NetcupError,
    },
    /// `what` says which step.
    #[error("{what}")]
    Call { what: String, source: NetcupError },
    #[error(
        "'{0}' is not an _acme-challenge record, which is all the ACME endpoints of the netcup REST \
         API can manage. This usually means the challenge was CNAME-delegated (cnameStrategy: \
         Follow) to a target without the '_acme-challenge.' prefix. Point the CNAME at an \
         _acme-challenge name, or use legacy credentials for this domain"
    )]
    NotAChallengeName(String),
    #[error(
        "the DNS of domain '{0}' is not managed through it. Add 'customer-number' and \
         'api-password' to the secret to use the legacy CCP API for this domain"
    )]
    NotManaged(String),
    #[error("'{fqdn}' does not lie in the zone '{zone}'")]
    Outside { fqdn: String, zone: String },
    #[error("unable to parse host and domain out of '{0}'")]
    Unparsable(String),
}

/// Says which step failed.
fn during(what: impl Into<String>) -> impl FnOnce(NetcupError) -> StepError {
    let what = what.into();
    |source| StepError::Call { what, source }
}

/// Solves challenges with the API that the secret of the issuer selects.
pub struct NetcupSolver {
    kube: Client,
    http: reqwest::Client,
    rest_endpoint: Url,
    legacy_endpoint: Url,
}

impl NetcupSolver {
    /// `kube` reads the secrets of the issuers.
    pub fn new(kube: Client) -> Result<Self, BoxError> {
        Ok(Self {
            kube,
            http: netcup::http_client()?,
            rest_endpoint: netcup::rest::ENDPOINT.parse()?,
            legacy_endpoint: netcup::legacy::ENDPOINT.parse()?,
        })
    }

    /// The credentials in the secret that the issuer refers to. It is read for every challenge,
    /// so that new ones take effect at once.
    async fn credentials(&self, challenge: &Challenge) -> Result<Credentials, SolveError> {
        let config: Config = challenge.config()?;
        if config.secret_ref.is_empty() {
            return Err(SolveError::NoSecretRef);
        }
        let namespace = if config.secret_namespace.is_empty() {
            &challenge.resource_namespace
        } else {
            &config.secret_namespace
        };
        let secret = format!("{namespace}/{}", config.secret_ref);
        let found = Api::<Secret>::namespaced(self.kube.clone(), namespace)
            .get(&config.secret_ref)
            .await;
        match found {
            Ok(found) => Credentials::from_secret(&found.data.unwrap_or_default())
                .map_err(|source| SolveError::Credentials { secret, source }),
            Err(source) => Err(SolveError::Secret {
                secret,
                source: Box::new(source),
            }),
        }
    }

    /// Reads the credentials and makes the change with their API.
    async fn apply(&self, challenge: &Challenge, change: Change) -> Result<(), SolveError> {
        let credentials = self.credentials(challenge).await?;
        let applied = match &credentials {
            Credentials::Rest { key } => {
                let api = netcup::rest::Rest::new(&self.http, &self.rest_endpoint, key);
                rest::apply(&api, key, challenge, change).await
            }
            Credentials::Legacy {
                customer,
                key,
                password,
            } => {
                let account = Account {
                    customer: *customer,
                    key,
                    password,
                    request_id: "",
                };
                legacy::apply(
                    &self.http,
                    &self.legacy_endpoint,
                    account,
                    challenge,
                    change,
                )
                .await
            }
        };
        applied.map_err(|source| SolveError::Netcup {
            api: credentials.api(),
            source,
        })?;
        info!(
            dns_name = challenge.dns_name,
            api = credentials.api(),
            "{}",
            match change {
                Change::Add => "presented challenge",
                Change::Remove => "cleaned up challenge",
            }
        );
        Ok(())
    }
}

impl Solver for NetcupSolver {
    type Error = SolveError;

    fn name(&self) -> &str {
        "netcup"
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        self.apply(challenge, Change::Add).await
    }

    /// Removes the record with the value of this challenge only.
    async fn clean_up(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        self.apply(challenge, Change::Remove).await
    }
}

#[cfg(test)]
mod tests;
