//! The secret of an issuer. Which keys it has decides which API is used.

use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use thiserror::Error;

/// Credentials of one of the APIs. It has no `Debug`, so that it cannot be logged.
pub enum Credentials {
    Rest {
        key: String,
    },
    Legacy {
        customer: i64,
        key: String,
        password: String,
    },
}

/// Why a secret holds no credentials.
#[derive(Debug, Error)]
pub enum CredentialsError {
    #[error("it has no 'api-key'")]
    NoApiKey,
    #[error("'{0}' is not text")]
    NotText(&'static str),
    /// Half a set of legacy credentials, which must not be taken for the REST API.
    #[error(
        "it has '{has}' but no '{lacks}': the legacy CCP API needs both, while the REST API needs \
         neither. {hint}"
    )]
    Half {
        has: &'static str,
        lacks: &'static str,
        hint: &'static str,
    },
    #[error("'customer-number' is not a number")]
    CustomerNumber,
}

/// What to do about a secret with half a set of legacy credentials. It guesses from its length
/// which kind the key is, for the message only: netcup does not document the lengths, so they
/// never decide which API is used.
pub fn half_set_hint(key: &str) -> &'static str {
    match key.len() {
        64 => {
            "The key is 64 characters, which looks like a REST API key: remove 'customer-number' \
             and 'api-password' from the secret to use the REST API."
        }
        50 => {
            "The key is 50 characters, which looks like a legacy CCP API key: add the missing key \
             to the secret."
        }
        _ => "Add the missing key to use the legacy CCP API, or remove both to use the REST API.",
    }
}

/// What to do about a key that the REST API rejected. The secret has no legacy credentials then.
pub fn rejected_key_hint(key: &str) -> &'static str {
    match key.len() {
        50 => {
            "The key is 50 characters, which looks like a legacy CCP API key: add \
             'customer-number' and 'api-password' to the secret to use the legacy CCP API."
        }
        _ => {
            "Check in the netcup control panel that it is a current REST API key of the account \
             that holds the domain."
        }
    }
}

impl Credentials {
    /// The credentials in the keys `api-key`, `customer-number` and `api-password`.
    pub fn from_secret(data: &BTreeMap<String, ByteString>) -> Result<Self, CredentialsError> {
        let text = |name: &'static str| {
            data.get(name)
                .map(|value| {
                    String::from_utf8(value.0.clone()).map_err(|_| CredentialsError::NotText(name))
                })
                .transpose()
        };
        let key = text("api-key")?.ok_or(CredentialsError::NoApiKey)?;
        let half = |has, lacks, key: &str| CredentialsError::Half {
            has,
            lacks,
            hint: half_set_hint(key),
        };
        match (text("customer-number")?, text("api-password")?) {
            (None, None) => Ok(Self::Rest { key }),
            (Some(_), None) => Err(half("customer-number", "api-password", &key)),
            (None, Some(_)) => Err(half("api-password", "customer-number", &key)),
            (Some(customer), Some(password)) => Ok(Self::Legacy {
                customer: customer
                    .parse()
                    .map_err(|_| CredentialsError::CustomerNumber)?,
                key,
                password,
            }),
        }
    }

    /// The name of the API, for messages.
    pub fn api(&self) -> &'static str {
        match self {
            Self::Rest { .. } => "netcup REST API",
            Self::Legacy { .. } => "legacy netcup CCP API",
        }
    }
}
