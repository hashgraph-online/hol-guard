use super::*;

pub(super) struct Review {
    id: String,
    answer: bool,
    text: String,
    released: bool,
}

impl Round {
    pub(super) fn reviewed(&mut self, answer: bool, text: &str) -> bool {
        if let Some(review) = &self.review {
            if review.answer == answer && review.text == text {
                return review.released;
            }
        }
        self.review = Some(Review {
            id: hex::encode(crate::encrypted_secret_store::random_bytes(16)),
            answer,
            text: text.to_owned(),
            released: false,
        });
        false
    }

    pub(in super::super) fn describe(&self, view: &mut Value, saving: bool) {
        if let Some(action) = self.plan.project_brief {
            view["project_brief"] = json!(action);
            view["brief_unavailable"] = json!(self.brief_unavailable);
        }
        if saving {
            view["inbox_selection"] = json!({
                "scope":self.owner, "epoch":self.plan.epoch, "routes":self.plan.routes
            });
        }
        view["inbox_names"] = json!(self
            .plan
            .routes
            .iter()
            .map(|r| &r.local_label)
            .collect::<Vec<_>>());
        if !saving && view["next"].is_string() {
            view["inbox_until"] = json!(self.until.to_rfc3339());
            if let Some(r) = self.review.as_ref().filter(|r| !r.released) {
                view["message_review"] = json!({"id":r.id,"answer":r.answer,"text":r.text});
            }
            if let Some(p) = &self.pending {
                view["relayed"] = json!(p.delivered);
            }
        }
    }
}

impl Engine {
    pub(crate) fn release_app_message(
        &mut self,
        runtime: &mut VerifiedRuntime,
        network: &str,
        thread_id: &str,
        review_id: &str,
    ) -> Result<Value, RuntimeError> {
        self.check_thread(runtime, network)?;
        let round = self
            .threads
            .get_mut(network)
            .filter(|t| t.id == thread_id && t.from_app && !t.ended())
            .and_then(|t| t.inbox.as_mut())
            .filter(|r| !r.stopping && r.until > chrono::Utc::now())
            .ok_or(RuntimeError::ScopeDenied)?;
        let review = round
            .review
            .as_mut()
            .filter(|r| r.id == review_id && !r.released)
            .ok_or(RuntimeError::ScopeDenied)?;
        review.released = true;
        round.next_check = Instant::now();
        Ok(json!({"released":true}))
    }
}
