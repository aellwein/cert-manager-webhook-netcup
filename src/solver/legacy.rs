//! A change of a challenge record through the legacy CCP API.

use cert_manager_webhook::Challenge;
use reqwest::Url;
use tracing::warn;

use super::{Change, StepError, during};
use crate::netcup::{
    legacy::{Account, Session},
    wire::Record,
};

/// Splits a name with a trailing dot into the host and the domain, which is the last two labels.
fn host_and_domain(fqdn: &str) -> Option<(&str, &str)> {
    let name = fqdn.strip_suffix('.')?;
    let (dot, _) = name.rmatch_indices('.').nth(1)?;
    let (host, domain) = (&name[..dot], &name[dot + 1..]);
    let complete = !host.is_empty() && domain.split('.').all(|label| !label.is_empty());
    complete.then_some((host, domain))
}

/// The records to send, so that the value of this challenge is there or not. Each value is a
/// record of its own, and those of other challenges are left alone.
fn changes(records: Vec<Record>, host: &str, value: &str, change: Change) -> Vec<Record> {
    let matching: Vec<Record> = records
        .into_iter()
        .filter(|record| {
            record.kind == "TXT" && record.hostname == host && record.destination == value
        })
        .collect();
    match change {
        Change::Add if !matching.is_empty() => Vec::new(),
        Change::Add => vec![Record {
            hostname: host.to_owned(),
            kind: "TXT".to_owned(),
            destination: value.to_owned(),
            state: "yes".to_owned(),
            ..Record::default()
        }],
        Change::Remove => matching
            .into_iter()
            .map(|record| Record {
                delete: true,
                ..record
            })
            .collect(),
    }
}

/// Makes the change within a session.
async fn apply_in(
    session: &Session<'_>,
    host: &str,
    domain: &str,
    value: &str,
    change: Change,
) -> Result<(), StepError> {
    let records = session.records(domain).await.map_err(during(format!(
        "unable to get the DNS records of '{domain}'"
    )))?;
    let changes = changes(records, host, value, change);
    if changes.is_empty() {
        return Ok(());
    }
    session
        .update_records(domain, &changes)
        .await
        .map(drop)
        .map_err(during(format!(
            "failed to change the TXT record of '{host}' in '{domain}'"
        )))
}

/// Logs in, makes the change and logs out again.
pub(super) async fn apply(
    http: &reqwest::Client,
    endpoint: &Url,
    account: Account<'_>,
    challenge: &Challenge,
    change: Change,
) -> Result<(), StepError> {
    let fqdn = &challenge.resolved_fqdn;
    let (host, domain) =
        host_and_domain(fqdn).ok_or_else(|| StepError::Unparsable(fqdn.clone()))?;
    let session = Session::login(http, endpoint, account)
        .await
        .map_err(during("unable to login"))?;
    let applied = apply_in(&session, host, domain, &challenge.key, change).await;
    // The change stands or has failed already, and a session ends by itself.
    if let Err(error) = session.logout().await {
        warn!(%error, "cannot logout");
    }
    applied
}
