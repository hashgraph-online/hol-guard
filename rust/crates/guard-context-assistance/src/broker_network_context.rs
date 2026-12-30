//! Host commands for opaque Network packages in a persistent CIGAR domain.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerNetworkContextDecision {
    Admit,
    Reject,
    Report,
}

impl BrokerNetworkContextDecision {
    fn command(
        self,
    ) -> (
        &'static str,
        BrokerNetworkContextReview,
        Option<&'static str>,
    ) {
        match self {
            Self::Admit => ("admit", BrokerNetworkContextReview::Admitted, None),
            Self::Reject => ("reject", BrokerNetworkContextReview::Rejected, None),
            Self::Report => (
                "report",
                BrokerNetworkContextReview::Reported,
                Some("user_reported"),
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerNetworkContextReview {
    Quarantined,
    Admitted,
    Rejected,
    Reported,
}

fn receipt(value: &Value, package_id: &str) -> Option<BrokerNetworkContextReview> {
    if value.as_object()?.len() != 2 || value["package_id"] != package_id {
        return None;
    }
    let review = value["review"].as_object()?;
    match (review.len(), review.get("state")?.as_str()?) {
        (1, "quarantined") => Some(BrokerNetworkContextReview::Quarantined),
        (1, "admitted") => Some(BrokerNetworkContextReview::Admitted),
        (1, "rejected") => Some(BrokerNetworkContextReview::Rejected),
        (2, "reported") if review.get("reason")?.as_str()? == "user_reported" => {
            Some(BrokerNetworkContextReview::Reported)
        }
        _ => None,
    }
}

impl VerifiedRuntime {
    /// Restore the local verifier's copy from the worker's exact reviewed source.
    pub fn restore_network_context_source(
        &mut self,
        handle: &BrokerDomainHandle,
        package_id: &str,
        source: &str,
        expected_digest: &str,
    ) -> Result<(), RuntimeError> {
        if !source.starts_with("network:") || !valid_id(source) {
            return Err(RuntimeError::ScopeDenied);
        }
        let epoch = self.brokers.domain(handle)?.epoch.clone();
        // Only a source verified in this call may remain readable.
        self.brokers
            .domains
            .get_mut(&handle.id)
            .ok_or(RuntimeError::ScopeDenied)?
            .sources
            .remove(source);
        self.require_network_context(handle, package_id)?;
        if !self.can_install_network_context_source(handle)? {
            return Err(RuntimeError::ScopeDenied);
        }
        let result = self.rpc(
            json!({
                "op":"broker_network_context_read_source","domain":handle.id,
                "package_id":package_id,"source":source,
            }),
            TIMEOUT,
        )?;
        let current = revision(&result["revision"], &epoch)?;
        let values = result["documents"]
            .as_array()
            .ok_or(RuntimeError::TransportFailed)?;
        if values.is_empty() || values.len() > 32 {
            return Err(RuntimeError::ContextStale);
        }
        let ordered: Vec<ContextDocument> = values
            .iter()
            .map(|value| {
                if value["source"] != source {
                    return Err(RuntimeError::ContextStale);
                }
                Ok(ContextDocument {
                    id: value["id"]
                        .as_str()
                        .ok_or(RuntimeError::ContextStale)?
                        .into(),
                    text: value["text"]
                        .as_str()
                        .ok_or(RuntimeError::ContextStale)?
                        .into(),
                    start_line: value["start_line"]
                        .as_u64()
                        .and_then(|line| u32::try_from(line).ok())
                        .ok_or(RuntimeError::ContextStale)?,
                })
            })
            .collect::<Result<_, _>>()?;
        let docs = documents(ordered, 32 * 1024)?;
        Self::verify_network_documents(&docs, expected_digest)?;
        self.brokers
            .domains
            .get_mut(&handle.id)
            .ok_or(RuntimeError::ScopeDenied)?
            .sources
            .insert(
                source.into(),
                Source {
                    revision: current,
                    documents: docs,
                    basis: BTreeMap::new(),
                },
            );
        Ok(())
    }

    fn verify_network_documents(
        docs: &BTreeMap<String, ContextDocument>,
        expected_digest: &str,
    ) -> Result<(), RuntimeError> {
        let exact: Vec<_> = docs
            .values()
            .map(|doc| (&doc.id, &doc.text, doc.start_line))
            .collect();
        let mut hash = Sha256::new();
        hash.update(b"guard-agent-network-context-source/v1\0");
        hash.update(serde_json::to_vec(&exact).map_err(|_| RuntimeError::ContextStale)?);
        if format!("{:x}", hash.finalize()) != expected_digest {
            return Err(RuntimeError::ContextStale);
        }
        Ok(())
    }

    /// Borrow a verified source without promoting it to permanent project notes.
    pub fn reviewed_network_documents(
        &self,
        handle: &BrokerDomainHandle,
        source: &str,
        expected_digest: &str,
    ) -> Result<&BTreeMap<String, ContextDocument>, RuntimeError> {
        if !source.starts_with("network:") {
            return Err(RuntimeError::ScopeDenied);
        }
        let docs = &self
            .brokers
            .domain(handle)?
            .sources
            .get(source)
            .ok_or(RuntimeError::ContextStale)?
            .documents;
        Self::verify_network_documents(docs, expected_digest)?;
        Ok(docs)
    }

    /// Install documents only through the worker's exact reviewed-source CAS.
    pub fn install_network_context_source(
        &mut self,
        handle: &BrokerDomainHandle,
        package_id: &str,
        source: &str,
        values: Vec<ContextDocument>,
    ) -> Result<BrokerRevision, RuntimeError> {
        self.require_network_context(handle, package_id)?;
        let expected = self.broker_source_revision(handle, source)?;
        let domain = self.brokers.domain(handle)?;
        if !domain.network_context_source_admission {
            return Err(RuntimeError::HandshakeFailed);
        }
        let epoch = domain.epoch.clone();
        let provenance = provenance(domain, &values, "reviewed_proposal")?;
        let ordered: Vec<_> = values.iter().map(|document| json!({
            "id":document.id,"source":source,"text":document.text,"start_line":document.start_line,
        })).collect();
        let docs = documents(values, 32 * 1024)?;
        let result = self.rpc(json!({
            "op":"broker_network_context_install_source","domain":handle.id,"package_id":package_id,
            "source":source,"expected":expected,"documents":ordered,"provenance":provenance,
        }), TIMEOUT)?;
        let current = match revision(&result["revision"], &epoch) {
            Ok(value) => value,
            Err(error) => {
                self.close();
                return Err(error);
            }
        };
        self.brokers
            .domains
            .get_mut(&handle.id)
            .ok_or(RuntimeError::ScopeDenied)?
            .sources
            .insert(
                source.into(),
                Source {
                    revision: current.clone(),
                    documents: docs,
                    basis: BTreeMap::new(),
                },
            );
        Ok(current)
    }

    /// Whether this verified, durable domain can keep Network review receipts.
    pub fn can_quarantine_network_context(
        &self,
        handle: &BrokerDomainHandle,
    ) -> Result<bool, RuntimeError> {
        let domain = self.brokers.domain(handle)?;
        Ok(domain.storage.is_some() && domain.network_context_quarantine)
    }

    pub fn can_install_network_context_source(
        &self,
        handle: &BrokerDomainHandle,
    ) -> Result<bool, RuntimeError> {
        let domain = self.brokers.domain(handle)?;
        Ok(domain.storage.is_some() && domain.network_context_source_admission)
    }

    fn require_network_context(
        &self,
        handle: &BrokerDomainHandle,
        package_id: &str,
    ) -> Result<(), RuntimeError> {
        if package_id.is_empty()
            || package_id.len() > 128
            || !package_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b":._-".contains(&byte))
        {
            return Err(RuntimeError::RequestInvalid);
        }
        let domain = self.brokers.domain(handle)?;
        let storage = domain.storage.as_ref().ok_or(RuntimeError::ScopeDenied)?;
        if !domain.network_context_quarantine {
            return Err(RuntimeError::HandshakeFailed);
        }
        storage.revalidate()
    }

    /// Verify the worker's exact, content-free review receipt.
    pub fn network_context_status(
        &mut self,
        handle: &BrokerDomainHandle,
        package_id: &str,
    ) -> Result<BrokerNetworkContextReview, RuntimeError> {
        self.require_network_context(handle, package_id)?;
        let result = self.rpc(
            json!({"op":"broker_network_context_status","domain":handle.id,"package_id":package_id}),
            TIMEOUT,
        )?;
        receipt(&result, package_id).ok_or_else(|| {
            self.close();
            RuntimeError::TransportFailed
        })
    }

    /// Store the caller-authenticated encrypted package and read back its state.
    pub fn quarantine_network_context(
        &mut self,
        handle: &BrokerDomainHandle,
        package: Value,
    ) -> Result<BrokerNetworkContextReview, RuntimeError> {
        let package_id = package["package_id"]
            .as_str()
            .ok_or(RuntimeError::RequestInvalid)?;
        self.require_network_context(handle, package_id)?;
        let result = self.rpc(
            json!({"op":"broker_network_context_submit","domain":handle.id,"package":package}),
            TIMEOUT,
        )?;
        if !result.is_null() {
            self.close();
            return Err(RuntimeError::TransportFailed);
        }
        self.network_context_status(handle, package_id)
    }

    /// Apply an operator decision once and verify its durable state on retry.
    pub fn review_network_context(
        &mut self,
        handle: &BrokerDomainHandle,
        package_id: &str,
        decision: BrokerNetworkContextDecision,
    ) -> Result<BrokerNetworkContextReview, RuntimeError> {
        let (decision, target, reason) = decision.command();
        let status = self.network_context_status(handle, package_id)?;
        if status == target {
            return Ok(status);
        }
        if status != BrokerNetworkContextReview::Quarantined {
            return Err(RuntimeError::ContextConflict);
        }
        let result = self.rpc(
            json!({"op":"broker_network_context_review","domain":handle.id,
                "package_id":package_id,"decision":decision,"reason":reason}),
            TIMEOUT,
        )?;
        if result.is_null() && self.network_context_status(handle, package_id)? == target {
            return Ok(target);
        }
        self.close();
        Err(RuntimeError::TransportFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_context_requires_exact_content_free_persistent_receipts() {
        let accepted = json!({"package_id":"test","review":{"state":"quarantined"}});
        assert_eq!(
            receipt(&accepted, "test"),
            Some(BrokerNetworkContextReview::Quarantined)
        );
        assert_eq!(receipt(&accepted, "other"), None);
        let with_payload =
            json!({"package_id":"test","review":{"state":"quarantined","payload":"opaque"}});
        assert_eq!(receipt(&with_payload, "test"), None);
        let reported =
            json!({"package_id":"test","review":{"state":"reported","reason":"user_reported"}});
        assert_eq!(
            receipt(&reported, "test"),
            Some(BrokerNetworkContextReview::Reported)
        );
    }
}
