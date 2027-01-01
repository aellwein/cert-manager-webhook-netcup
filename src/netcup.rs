//! Clients of the two DNS APIs of netcup: the REST API at `api.netcup.com`, and the legacy CCP API.

pub mod legacy;
pub mod rest;
pub mod wire;

use std::time::Duration;

use reqwest::Response;
#[cfg(test)]
use rustls::crypto::aws_lc_rs;
use thiserror::Error;

use self::wire::Message;

/// How much of an answer is read.
const BODY_LIMIT: usize = 1 << 20;

/// What the clients call themselves. Some gateways refuse a request that does not say.
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// How long a call may take.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Why a call of one of the APIs failed.
#[derive(Debug, Error)]
pub enum NetcupError {
    #[error("{0:?} is no URL of an API")]
    Endpoint(String),
    #[error("request to netcup failed")]
    Request(#[from] reqwest::Error),
    #[error("netcup returned HTTP {status}{}", quoted(body))]
    Http { status: u16, body: String },
    #[error("cannot decode the answer of netcup (HTTP {status}){}", quoted(body))]
    Decode {
        status: u16,
        /// The start of the answer, without the credentials.
        body: String,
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

/// The excerpt of an answer, after a colon.
fn quoted(body: &str) -> String {
    if body.is_empty() {
        String::new()
    } else {
        format!(": {body}")
    }
}

/// The start of an answer, on one line, for an error message. `secrets` are blanked out, as an
/// error page may repeat what was sent.
fn excerpt(body: &[u8], secrets: &[&str]) -> String {
    const LIMIT: usize = 200;
    let words: Vec<String> = String::from_utf8_lossy(body)
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let text = secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .fold(words.join(" "), |text, secret| text.replace(secret, "***"));
    match text.char_indices().nth(LIMIT) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text,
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
///
/// It writes header names as `Authorization`, not `authorization`: over HTTP/1.1 the REST API
/// ignores the lowercase form and answers that no token was passed.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .http1_title_case_headers()
        .user_agent(USER_AGENT)
        .timeout(TIMEOUT)
        .build()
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

#[cfg(test)]
fn test_client() -> reqwest::Client {
    // `reqwest` leaves the choice to the application, which the tests stand in for.
    let _ = aws_lc_rs::default_provider().install_default();
    http_client().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_an_answer_without_the_secrets() {
        let body = b"<html>\n  you sent  key-1 and pass-2 </html>";

        assert_eq!(
            excerpt(body, &["key-1", "pass-2", ""]),
            "<html> you sent *** and *** </html>"
        );
        assert_eq!(excerpt(&[b'x'; 500], &[]).len(), 203);
    }
}
