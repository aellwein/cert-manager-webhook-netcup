//! Clients of the two DNS APIs of netcup: the REST API at `api.netcup.com`, and the legacy CCP API.

pub mod legacy;
pub mod rest;
pub mod wire;

use std::time::Duration;

use reqwest::Response;
use thiserror::Error;

use self::wire::Message;

/// How much of an answer is read.
const BODY_LIMIT: usize = 1 << 20;

/// How long a call may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Why a call of one of the APIs failed.
#[derive(Debug, Error)]
pub enum NetcupError {
    #[error("{0:?} is no URL of an API")]
    Endpoint(String),
    #[error("request to netcup failed")]
    Request(#[from] reqwest::Error),
    #[error("netcup returned HTTP {0}")]
    Http(u16),
    #[error("cannot decode the answer of netcup (HTTP {status})")]
    Decode {
        status: u16,
        source: serde_json::Error,
    },
    /// The REST API refused.
    #[error("netcup returned HTTP {status}{}", listed(errors))]
    Refused { status: u16, errors: Vec<Message> },
    /// The legacy API refused.
    #[error("{action} failed: ({code}) {short} {long}")]
    Legacy {
        action: &'static str,
        code: i64,
        short: String,
        long: String,
    },
    #[error("no domain of this account owns {0:?}")]
    NoDomain(String),
}

/// The messages of the REST API, after a colon.
fn listed(errors: &[Message]) -> String {
    let texts: Vec<String> = errors
        .iter()
        .map(|error| format!("{}: {}", error.code, error.message))
        .collect();
    if texts.is_empty() {
        String::new()
    } else {
        format!(": {}", texts.join("; "))
    }
}

impl NetcupError {
    /// Whether the REST API gave `code` as a reason.
    fn has_code(&self, code: &str) -> bool {
        matches!(self, Self::Refused { errors, .. } if errors.iter().any(|error| error.code == code))
    }

    /// Whether the REST API knows nothing of what was asked for.
    pub fn is_not_found(&self) -> bool {
        self.has_code("resourceDoesNotExist")
    }

    /// Whether the REST API rejected the key.
    pub fn is_auth_error(&self) -> bool {
        self.has_code("authenticationError")
    }
}

/// The HTTP client of both APIs.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder().timeout(TIMEOUT).build()
}

/// The body, cut off at [`BODY_LIMIT`].
async fn read_body(mut response: Response) -> Result<Vec<u8>, reqwest::Error> {
    let mut body = Vec::new();
    while body.len() < BODY_LIMIT {
        let Some(chunk) = response.chunk().await? else {
            break;
        };
        body.extend_from_slice(&chunk);
    }
    body.truncate(BODY_LIMIT);
    Ok(body)
}
