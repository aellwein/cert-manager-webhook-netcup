//! The listing of domains, and the DNS zones with their revisions, records and change sets.

use reqwest::{Method, Url};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::{Rest, undecodable};
use crate::netcup::{
    NetcupError, excerpt,
    wire::{self, ChangeSet, DnsRecord, Domain, Envelope, Meta, RecordInput, Revision},
};

/// The order of a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Ascending,
    Descending,
}

/// Sorting and paging of a listing. What is `None` is left to netcup.
#[derive(Debug, Clone, Default)]
pub struct ListOptions {
    /// The field to sort by, such as `domainId` or `fqdn` for domains.
    pub field: Option<String>,
    pub direction: Option<Direction>,
    /// Counted from 1.
    pub page: Option<u32>,
    pub per_page: Option<u32>,
}

impl ListOptions {
    fn append_to(&self, url: &mut Url) {
        let direction = self.direction.map(|direction| match direction {
            Direction::Ascending => "asc",
            Direction::Descending => "desc",
        });
        append(url, "field", self.field.as_deref());
        append(url, "direction", direction);
        append(url, "page", self.page);
        append(url, "perPage", self.per_page);
    }
}

/// Filtering, sorting and paging of the listing of domains.
#[derive(Debug, Clone, Default)]
pub struct DomainListOptions {
    pub list: ListOptions,
    pub fqdn: Option<String>,
    pub domain_id: Option<i64>,
}

/// One page of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub meta: Option<Meta>,
}

/// Adds a parameter to the query of `url`, if there is a value.
fn append(url: &mut Url, name: &str, value: Option<impl ToString>) {
    if let Some(value) = value {
        url.query_pairs_mut().append_pair(name, &value.to_string());
    }
}

impl Rest<'_> {
    /// The domains of the account. netcup answers an empty listing, and a page past the last one,
    /// with an error for which [`NetcupError::is_not_found`] holds.
    pub async fn list_domains(
        &self,
        options: &DomainListOptions,
    ) -> Result<Page<Domain>, NetcupError> {
        let mut url = self.url(&["domain"])?;
        options.list.append_to(&mut url);
        append(&mut url, "fqdn", options.fqdn.as_deref());
        append(&mut url, "domainId", options.domain_id);
        self.fetch_page(url).await
    }

    /// The types of records that netcup supports.
    pub async fn record_types(&self) -> Result<Vec<String>, NetcupError> {
        let url = self.url(&["dns", "recordType"])?;
        let (status, envelope) = self.send(Method::GET, url, None::<&()>).await?;
        wire::record_types(envelope.result).map_err(undecodable(status))
    }

    /// The revisions of the zone of a domain.
    pub async fn revisions(
        &self,
        domain: i64,
        options: &ListOptions,
    ) -> Result<Page<Revision>, NetcupError> {
        let mut url = self.zone_url(domain, &[])?;
        options.append_to(&mut url);
        self.fetch_page(url).await
    }

    /// A new revision to make changes in.
    pub async fn create_revision(&self, domain: i64) -> Result<Revision, NetcupError> {
        let url = self.zone_url(domain, &[])?;
        self.fetch(Method::POST, url, None::<&()>).await
    }

    pub async fn revision(&self, domain: i64, revision: &str) -> Result<Revision, NetcupError> {
        let url = self.zone_url(domain, &[revision])?;
        self.fetch(Method::GET, url, None::<&()>).await
    }

    /// Discards a revision.
    pub async fn delete_revision(&self, domain: i64, revision: &str) -> Result<(), NetcupError> {
        let url = self.zone_url(domain, &[revision])?;
        self.send(Method::DELETE, url, None::<&()>).await?;
        Ok(())
    }

    /// Publishes a revision.
    pub async fn commit_revision(
        &self,
        domain: i64,
        revision: &str,
    ) -> Result<Revision, NetcupError> {
        let url = self.zone_url(domain, &[revision, "commit"])?;
        self.fetch(Method::POST, url, None::<&()>).await
    }

    /// The records of a revision. netcup takes no paging here, but says how the listing is paged.
    pub async fn records(
        &self,
        domain: i64,
        revision: &str,
    ) -> Result<Page<DnsRecord>, NetcupError> {
        let url = self.zone_url(domain, &[revision, "record"])?;
        self.fetch_page(url).await
    }

    pub async fn record(
        &self,
        domain: i64,
        revision: &str,
        record: &str,
    ) -> Result<DnsRecord, NetcupError> {
        let url = self.zone_url(domain, &[revision, "record", record])?;
        self.fetch(Method::GET, url, None::<&()>).await
    }

    /// Adds a record to a revision. It takes effect when the revision is committed.
    pub async fn create_record(
        &self,
        domain: i64,
        revision: &str,
        input: &RecordInput,
    ) -> Result<DnsRecord, NetcupError> {
        let url = self.zone_url(domain, &[revision, "record"])?;
        self.fetch(Method::POST, url, Some(input)).await
    }

    /// Removes a record from a revision. It takes effect when the revision is committed.
    pub async fn delete_record(
        &self,
        domain: i64,
        revision: &str,
        record: &str,
    ) -> Result<(), NetcupError> {
        let url = self.zone_url(domain, &[revision, "record", record])?;
        self.send(Method::DELETE, url, None::<&()>).await?;
        Ok(())
    }

    /// Applies a change set to the zone, and returns the revision that has it.
    pub async fn apply_changes(
        &self,
        domain: i64,
        changes: &ChangeSet,
    ) -> Result<Revision, NetcupError> {
        let url = self.url(&["domain", &domain.to_string(), "changeset"])?;
        self.fetch(Method::POST, url, Some(changes)).await
    }

    /// Applies a change set to a revision that is there already.
    pub async fn apply_revision_changes(
        &self,
        domain: i64,
        revision: &str,
        changes: &ChangeSet,
    ) -> Result<Revision, NetcupError> {
        let url = self.zone_url(domain, &[revision, "changeset"])?;
        self.fetch(Method::POST, url, Some(changes)).await
    }

    /// The description of the API as it is served, which has no envelope.
    pub async fn openapi_spec(&self) -> Result<Value, NetcupError> {
        let url = self.url(&["openapi.json"])?;
        let (status, failed, body) = self.exchange(Method::GET, url, None::<&()>).await?;
        if failed {
            let errors = wire::envelope(&body)
                .ok()
                .and_then(|envelope| envelope.errors)
                .unwrap_or_default();
            return Err(NetcupError::Refused { status, errors });
        }
        serde_json::from_slice(&body).map_err(|source| NetcupError::Decode {
            status,
            body: excerpt(&body, &[self.key]),
            source,
        })
    }

    /// The URL of the revisions of a domain, followed by `segments`.
    fn zone_url(&self, domain: i64, segments: &[&str]) -> Result<Url, NetcupError> {
        let domain = domain.to_string();
        let mut path = vec!["domain", domain.as_str(), "dns", "revision"];
        path.extend_from_slice(segments);
        self.url(&path)
    }

    /// A call whose result is one thing.
    async fn fetch<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        payload: Option<&impl Serialize>,
    ) -> Result<T, NetcupError> {
        let (status, envelope) = self.send(method, url, payload).await?;
        T::deserialize(envelope.result).map_err(undecodable(status))
    }

    /// A page of a listing.
    async fn fetch_page<T: DeserializeOwned>(&self, url: Url) -> Result<Page<T>, NetcupError> {
        let (status, Envelope { meta, result, .. }) =
            self.send(Method::GET, url, None::<&()>).await?;
        let items = wire::list(result).map_err(undecodable(status))?;
        Ok(Page { items, meta })
    }
}
