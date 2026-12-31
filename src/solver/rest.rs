//! A change of a challenge record through the ACME endpoints of the REST API.

use cert_manager_webhook::Challenge;

use super::{Change, StepError, credentials::key_hint, during};
use crate::netcup::rest::Rest;

/// The only names that the ACME endpoints can manage start with this.
const PREFIX: &str = "_acme-challenge.";

/// The name of a challenge record relative to its zone, as netcup wants it: without the prefix,
/// and `@` for the zone itself.
fn scope<'a>(fqdn: &'a str, zone: &str) -> Option<&'a str> {
    let name = fqdn
        .strip_suffix('.')
        .unwrap_or(fqdn)
        .strip_prefix(PREFIX)?;
    let zone = zone.strip_suffix('.').unwrap_or(zone);
    if name == zone {
        return Some("@");
    }
    name.strip_suffix(zone)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|scope| !scope.is_empty())
}

/// Looks up the domain of the challenge, and adds or removes its record there.
pub(super) async fn apply(
    api: &Rest<'_>,
    key: &str,
    challenge: &Challenge,
    change: Change,
) -> Result<(), StepError> {
    let fqdn = &challenge.resolved_fqdn;
    if !fqdn.starts_with(PREFIX) {
        return Err(StepError::NotAChallengeName(fqdn.clone()));
    }
    let domain = match api.resolve_domain(fqdn).await {
        Ok(domain) => domain,
        Err(source) if source.is_auth_error() => {
            return Err(StepError::Key {
                hint: key_hint(key),
                source,
            });
        }
        Err(source) => {
            return Err(during(format!(
                "unable to find a netcup domain for '{fqdn}'"
            ))(source));
        }
    };
    if !domain.is_dns_managed {
        return Err(StepError::NotManaged(domain.fqdn));
    }
    let scope = scope(fqdn, &domain.fqdn).ok_or_else(|| StepError::Outside {
        fqdn: fqdn.clone(),
        zone: domain.fqdn.clone(),
    })?;
    match change {
        Change::Add => api
            .add_challenge(domain.id, scope, &challenge.key)
            .await
            .map_err(during(format!(
                "failed to set the challenge record for '{fqdn}'"
            ))),
        Change::Remove => api
            .delete_challenge(domain.id, scope, &challenge.key)
            .await
            .map_err(during(format!(
                "failed to remove the challenge record for '{fqdn}'"
            ))),
    }
}
