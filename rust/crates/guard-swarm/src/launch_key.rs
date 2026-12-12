//! Encrypted journal lookup key for a resident launch. Never a launch grant.
use super::{digest, replay, Launch, Service};

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchKey {
    epoch: String,
    request_id: String,
    pub(super) fingerprint: String,
}

impl LaunchKey {
    pub(super) fn run_id(&self) -> Result<String, &'static str> {
        if self.fingerprint.len() != 64
            || !self.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || !crate::valid_id(&self.request_id)
        {
            return Err("swarm_request_invalid");
        }
        Ok(format!("run-{}", &self.fingerprint[..32]))
    }
}

impl Service {
    /// Reconcile an uncertain launch without admitting another run. A missing
    /// receipt can still mean the first request is in flight.
    pub fn launch_receipt(
        &self,
        key: &LaunchKey,
    ) -> Result<Option<crate::LaunchReceipt>, &'static str> {
        self.check_epoch(&key.epoch)?;
        let run_id = key.run_id()?;
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        let Some(agent) = replay(&registry, &key.request_id, &key.fingerprint, true)? else {
            return Ok(None);
        };
        if agent.id != run_id {
            return Err("swarm_request_conflict");
        }
        Ok(Some(crate::LaunchReceipt {
            run_digest: digest(&("guard-swarm-run/v1", &self.epoch, &agent.id))?,
            state: agent.state,
        }))
    }
}

impl Launch {
    pub fn receipt_key(&self) -> Result<LaunchKey, &'static str> {
        self.validate()?;
        Ok(LaunchKey {
            epoch: self.epoch.clone(),
            request_id: self.request_id.clone(),
            fingerprint: digest(self)?,
        })
    }
}
