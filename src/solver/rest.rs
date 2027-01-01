//! A change of a challenge record through the ACME endpoints of the REST API.

use cert_manager_webhook::Challenge;

use super::{Change, StepError, credentials::rejected_key_hint, during};
use crate::netcup::rest::{CHALLENGE_PREFIX, Rest, acme_scope};

/// Looks up the domain of the challenge, and adds or removes its record there.
pub(super) async fn apply(
    api: &Rest<'_>,
    key: &str,
    challenge: &Challenge,
    change: Change,
) -> Result<(), StepError> {
    let fqdn = &challenge.resolved_fqdn;
    if !fqdn.starts_with(CHALLENGE_PREFIX) {
        return Err(StepError::NotAChallengeName(fqdn.clone()));
    }
    let domain = match api.resolve_domain(fqdn).await {
        Ok(domain) => domain,
        Err(source) if source.is_auth_error() => {
            return Err(StepError::Key {
                hint: rejected_key_hint(key),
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
    let scope = acme_scope(fqdn, &domain.fqdn).ok_or_else(|| StepError::Outside {
        fqdn: fqdn.clone(),
        zone: domain.fqdn.clone(),
    })?;
    match change {
        Change::Add => api
            .add_challenge(domain.id, scope, &challenge.key)
            .await
            .map(drop)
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
