//! An inbox can send peer prose to its enrolled owner for a decision.
//! Tool-enabled agents get only a state until the exact message is released.
use super::*;

pub(super) const REVIEW: &str = "peer-review-v1";

pub(super) enum Decision {
    Allow,
    Decline,
    Pending(String, String),
}

impl Dispatch<'_> {
    pub(super) fn read_answer(
        &self,
        state: &State,
        exchange: &Exchange,
        expiry: &str,
        unlock: impl FnOnce(),
    ) -> Reply {
        let destination = round_inbox::Route {
            key_id: self.peer.key_id.clone(),
            uaid: self.peer.address.clone(),
            local_label: self.peer.name.clone(),
        };
        let answer = round_inbox::answer(
            self.home,
            &self.endpoint.network,
            self.epoch,
            &destination,
            &exchange.packet.message_id,
            "peer-answer-v1",
        )
        .map_err(|_| changed())?;
        match answer {
            None => Ok(json!({"state":"waiting"})),
            Some(round_inbox::Answer::Reply(text)) => {
                if exchange.kind.as_deref() == Some("collaborate") && text != "declined" {
                    let decision = self.review(
                        state,
                        "answer",
                        &exchange.packet.message_id,
                        &exchange.digest,
                        &text,
                    )?;
                    unlock();
                    match decision {
                        review::Decision::Allow => {}
                        review::Decision::Decline => return Ok(json!({"state":"declined"})),
                        review::Decision::Pending(ticket, body) => {
                            return self.request_review(&ticket, &body, expiry)
                        }
                    }
                }
                dispatch::answer(exchange, self.peer, &text)
            }
            _ => Err(changed()),
        }
    }

    pub(super) fn review(
        &self,
        state: &State,
        direction: &str,
        message_id: &str,
        task: &str,
        message: &str,
    ) -> Result<Decision, (u16, Value)> {
        if !self.peer.written_replies || self.peer.reciprocal.is_none() {
            return Err(changed());
        }
        let body = json!({"kind":direction, "from":self.peer.name, "message":message}).to_string();
        let mut digest = Sha256::digest(
            json!([
                REVIEW,
                self.endpoint.network,
                self.epoch,
                self.grant.runtime_id,
                self.handle,
                self.peer.reciprocal,
                message_id,
                task,
                body
            ])
            .to_string(),
        );
        let ticket = delivery::message_uuid(&mut digest);
        let id = format!("decision-{ticket}");
        let Some(p) = state
            .context_proposals
            .iter()
            .find(|p| p.package.package_id == id)
        else {
            return Ok(Decision::Pending(ticket, body));
        };
        let source = p.verified_source.as_ref().ok_or_else(changed)?;
        if !from_owner(p, self.endpoint, self.grant, self.epoch, "peer-release-v1")
            || p.state != "quarantined"
            || !not_expired(&p.package.expires_at)
        {
            return Err(changed());
        }
        let (200, preview) = context_workspace::preview_verified_context(state, &id) else {
            return Err(changed());
        };
        let Some([doc]) = preview["documents"].as_array().map(Vec::as_slice) else {
            return Err(changed());
        };
        let namespace = context_documents::workspace_source(&self.endpoint.network, &id);
        if preview["ciphertext_digest"] != source.ciphertext_digest
            || doc["id"] != context_documents::document_id(&namespace, "context-note")
        {
            return Err(changed());
        }
        match doc["text"].as_str() {
            Some("allow") => Ok(Decision::Allow),
            Some("decline") => Ok(Decision::Decline),
            _ => Err(changed()),
        }
    }

    pub(super) fn request_review(&self, ticket: &str, body: &str, expiry: &str) -> Reply {
        let owner = Introduction {
            address: self.endpoint.address.clone(),
            key_id: self.endpoint.peer.clone(),
            ..self.peer.clone()
        };
        let reviewer = Dispatch {
            peer: &owner,
            ..*self
        };
        reviewer.send(ticket, body, expiry, Some(REVIEW.into()))?;
        Ok(json!({"state":"needs_review"}))
    }
}

pub(super) fn from_owner(
    proposal: &ContextProposal,
    endpoint: &Endpoint,
    grant: &PairedGrant,
    epoch: u64,
    class: &str,
) -> bool {
    let (Some(source), Some(receipt)) = (&proposal.verified_source, &proposal.relay_receipt) else {
        return false;
    };
    let package = &proposal.package;
    if package.disclosure_class != class
            || (class == "cluster-peer-v1" && !is_uuid(&package.package_id))
            || source.network_id != endpoint.network
            || source.sender_key_id != endpoint.peer
            || source.relay_envelope_digest.is_none()
            || receipt.runtime_id != grant.runtime_id
            // The signed introduction is the recipient's own dashboard approval
            // only when the broker independently binds its sender to this account.
            // Neither a CLI action nor an owner question can supply that binding.
            || receipt.same_owner_sender.as_deref().is_none_or(|sender|
                endpoint.address.strip_prefix("uaid:cluster:") != Some(sender))
            || receipt.received_epoch != Some(epoch)
            || !not_expired(&receipt.expires_at)
    {
        return false;
    }
    true
}
