//! Freshness admission for the direct resident hook lane.
//!
//! The daemon path waits for the publisher's ACK, which Python withdraws as
//! soon as it observes a policy input change. A hook that bypasses the daemon
//! needs the same guarantee from the resident alone. Each push may carry the
//! state its snapshot was compiled against; the resident keeps that binding in
//! memory and, before every direct use, requires that:
//!
//! - the publisher's ACK file still names this generation and digest, with an
//!   unexpired lease (the publisher unlinks it whenever it withdraws its ACK);
//! - the request workspace was settled by this snapshot, or, for a hook, is a
//!   file-less canonical subdirectory of one
//!   (`policy_store_direct_lane_subdirectory.rs`);
//! - every watched non-database input still has the stat identity the
//!   publisher observed before compiling.
//!
//! Any failure defers to the daemon path, which is unchanged.

use super::*;
use base64ct::{Base64UrlUnpadded, Encoding};
#[cfg(windows)]
use guard_policy_snapshot::WindowsWorkspaceReadinessLease;
#[cfg(unix)]
use guard_policy_snapshot::WorkspaceReadinessLease;
use guard_policy_snapshot::{
    DirectLaneBindingV1, DirectLaneEnvironmentV1, DirectLaneInputV1,
    DirectLanePolicyIntegrityStateV1, DirectLaneSecretV1, DirectLaneStatV1,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[path = "policy_store_direct_lane_ack.rs"]
mod ack;
use ack::{
    live_publisher_ack, DirectLaneAckV1, DIRECT_LANE_ACK_MAX_LEASE_MS, DIRECT_LANE_ACK_SCHEMA,
};
pub(crate) use ack::{
    windows_ack_owner, DIRECT_LANE_ACK_DIRECTORY, DIRECT_LANE_ACK_FILE_NAME,
    DIRECT_LANE_ACK_MAX_BYTES,
};

/// What one store has settled about the publisher's ACK.
#[derive(Default)]
pub(crate) struct DirectLaneAckWait {
    /// The newest generation whose settle wait a hook has already claimed, so
    /// only that hook waits and every other hook defers straight away.
    pub(crate) claimed: AtomicU64,
    /// A settle budget, in milliseconds, that replaces the shipped one, or
    /// zero for the shipped one. Tests that race an ACK into that window
    /// widen it: a stalled runner can close the window before the racing
    /// write lands, and the settled wait then reads as a mismatch.
    #[cfg(test)]
    pub(crate) settle_override_ms: AtomicU64,
}

/// How long a hook waits for the ACK of a snapshot the resident has already
/// bound. The publisher writes the ACK as soon as the resident accepts the
/// push, so this covers one ACK write, not a publish.
const DIRECT_LANE_ACK_SETTLE: Duration = Duration::from_millis(250);
const DIRECT_LANE_ACK_SETTLE_POLL: Duration = Duration::from_millis(5);

pub(crate) struct DirectLaneBinding {
    generation: u64,
    policy_digest: String,
    #[cfg(unix)]
    workspace_readiness_lease: Option<WorkspaceReadinessLease>,
    #[cfg(windows)]
    windows_workspace_readiness_lease: Option<WindowsWorkspaceReadinessLease>,
    workspaces: BTreeSet<String>,
    inputs: Vec<DirectLaneInputV1>,
    pub(crate) home_dir: Option<String>,
    pub(crate) harness_postures: Option<BTreeMap<String, String>>,
    pub(crate) local_cli_block_rules: Option<bool>,
    pub(crate) evidence_drain: Option<bool>,
    legacy_evidence_sealed: AtomicBool,
    evidence_consumer: Option<String>,
    consumer_ack_settle_until: OnceLock<Instant>,
    #[cfg(windows)]
    windows_evidence_ack: Arc<std::sync::Mutex<windows_evidence::AckState>>,
    pub(crate) contained_sink_command: Option<Vec<String>>,
    pub(crate) integrity_key: Option<DirectLaneIntegrityKey>,
    /// The daemon's process environment for exact-action proofs.
    pub(crate) exact_action_environment: Option<DirectLaneEnvironmentV1>,
    /// The daemon's extension-control digest for exact-action proofs.
    pub(crate) exact_action_control_digest: Option<String>,
    /// The policy-integrity state the daemon refreshed when it published.
    pub(crate) policy_integrity_state: Option<DirectLanePolicyIntegrityStateV1>,
    /// What the daemon queues a reviewed `PreToolUse` for approval with.
    pub(crate) review: DirectLaneReviewFacts,
    /// The managed-policy view the daemon resolves Pi structured output
    /// mediation from.
    pub(crate) structured_output_config: Option<serde_json::Value>,
    /// The tool-call view the daemon decides a relayed MCP tool call with.
    pub(crate) mcp_relay: Option<serde_json::Value>,
    /// Whether the daemon's drain raises a queued connector review's notice.
    pub(crate) connector_setup_notice: Option<bool>,
    /// Whether the drain skips a direct answer's activity the resident queued.
    pub(crate) resident_activity: Option<bool>,
}

impl DirectLaneBinding {
    pub(crate) fn accepts_evidence(&self) -> bool {
        self.evidence_drain == Some(true) && !self.legacy_evidence_sealed.load(Ordering::SeqCst)
    }
}

/// The daemon's policy-integrity key, held only in memory.
pub(crate) struct DirectLaneIntegrityKey {
    pub(crate) key: Zeroizing<Vec<u8>>,
    pub(crate) key_id: String,
}

impl DirectLaneIntegrityKey {
    /// The bound key, or `None` when it does not decode; the hooks that need
    /// it then stay with the daemon.
    fn decode(key_b64: Option<DirectLaneSecretV1>, key_id: Option<String>) -> Option<Self> {
        let encoded = Zeroizing::new(key_b64?.0);
        let key = Zeroizing::new(Base64UrlUnpadded::decode_vec(&encoded).ok()?);
        if key.is_empty() {
            return None;
        }
        Some(Self {
            key,
            key_id: key_id?,
        })
    }
}

#[cfg(test)]
impl DirectLaneBinding {
    /// A binding with no admitted inputs and no optional state, for tests of
    /// the hooks that read its state.
    pub(crate) fn empty_for_tests() -> Self {
        Self {
            generation: 1,
            policy_digest: String::new(),
            #[cfg(unix)]
            workspace_readiness_lease: None,
            #[cfg(windows)]
            windows_workspace_readiness_lease: None,
            workspaces: BTreeSet::new(),
            inputs: Vec::new(),
            home_dir: None,
            harness_postures: None,
            local_cli_block_rules: None,
            evidence_drain: None,
            legacy_evidence_sealed: AtomicBool::new(false),
            evidence_consumer: None,
            consumer_ack_settle_until: OnceLock::new(),
            #[cfg(windows)]
            windows_evidence_ack: Arc::default(),
            contained_sink_command: None,
            integrity_key: None,
            exact_action_environment: None,
            exact_action_control_digest: None,
            policy_integrity_state: None,
            review: DirectLaneReviewFacts::default(),
            structured_output_config: None,
            mcp_relay: None,
            connector_setup_notice: None,
            resident_activity: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectLaneDefer {
    Unbound,
    SnapshotUnavailable,
    AckMissing,
    AckMismatch,
    AckExpired,
    WorkspaceUnknown,
    InputChanged,
}

impl DirectLaneDefer {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Unbound => "direct_lane_unbound",
            Self::SnapshotUnavailable => "direct_lane_snapshot_unavailable",
            Self::AckMissing => "direct_lane_ack_missing",
            Self::AckMismatch => "direct_lane_ack_mismatch",
            Self::AckExpired => "direct_lane_ack_expired",
            Self::WorkspaceUnknown => "direct_lane_workspace_unknown",
            Self::InputChanged => "direct_lane_input_changed",
        }
    }
}

impl PolicySnapshotStore {
    /// Replace the binding with the one pushed for the accepted snapshot.
    /// A push without a binding clears it, closing the lane.
    pub(super) fn bind_direct_lane(
        &self,
        generation: u64,
        policy_digest: &str,
        binding: Option<DirectLaneBindingV1>,
    ) {
        let next = binding.map(|binding| {
            Arc::new(DirectLaneBinding {
                generation,
                policy_digest: policy_digest.to_owned(),
                #[cfg(unix)]
                workspace_readiness_lease: binding.workspace_readiness_lease,
                #[cfg(windows)]
                windows_workspace_readiness_lease: binding.windows_workspace_readiness_lease,
                workspaces: binding.workspaces.into_iter().collect(),
                inputs: binding.inputs,
                home_dir: binding.home_dir,
                harness_postures: binding.harness_postures,
                local_cli_block_rules: binding.local_cli_block_rules,
                evidence_drain: binding.evidence_drain,
                legacy_evidence_sealed: AtomicBool::new(false),
                evidence_consumer: binding.evidence_consumer,
                consumer_ack_settle_until: OnceLock::new(),
                #[cfg(windows)]
                windows_evidence_ack: Arc::default(),
                contained_sink_command: binding.contained_sink_command,
                integrity_key: DirectLaneIntegrityKey::decode(
                    binding.integrity_key_b64,
                    binding.integrity_key_id,
                ),
                exact_action_environment: binding.exact_action_environment,
                exact_action_control_digest: binding.exact_action_control_digest,
                policy_integrity_state: binding.policy_integrity_state,
                review: DirectLaneReviewFacts::parse(
                    binding.blocked_request_mode,
                    binding.approval_center_origin,
                    binding.review_oauth_source,
                    binding.review_host_cwd,
                ),
                structured_output_config: binding.structured_output_config,
                mcp_relay: binding.mcp_relay,
                connector_setup_notice: binding.connector_setup_notice,
                resident_activity: binding.resident_activity,
            })
        });
        #[cfg(windows)]
        let _publication = self
            .windows_ack_publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if next.is_none() {
            self.forget_direct_lane_admission();
        }
        match self.direct_lane.lock() {
            Ok(mut current) => {
                #[cfg(windows)]
                let next = windows_evidence::retain_ack_state(current.as_ref(), next);
                self.keep_replaced_consumer(current.as_ref(), next.as_ref());
                *current = next;
            }
            // A poisoned binding can never be read again, so the lane stays
            // closed; recover the lock only to drop what it held.
            Err(poisoned) => *poisoned.into_inner() = None,
        }
    }

    /// Admit the current snapshot for a direct hook in `workspace`, or name
    /// why the hook must take the daemon path.
    #[cfg(all(test, unix))]
    pub(crate) fn admit_direct_lane(
        &self,
        workspace: &str,
    ) -> Result<Arc<AdmittedPolicySnapshot>, DirectLaneDefer> {
        self.admit_direct_hook(workspace)
            .map(|(snapshot, _binding)| snapshot)
    }

    /// The home the bound daemon gives a hook that names none.
    pub(crate) fn direct_lane_home_dir(&self) -> Option<String> {
        self.direct_lane.lock().ok().and_then(|binding| {
            binding
                .as_ref()
                .and_then(|binding| binding.home_dir.clone())
        })
    }

    /// Whether the bound daemon drains the direct lane's evidence queue.
    /// A lane that was never published, or one whose daemon does not drain
    /// it, leaves anything queued unrecorded.
    pub(crate) fn direct_lane_evidence_drain(&self) -> bool {
        self.direct_lane.lock().is_ok_and(|binding| {
            binding
                .as_deref()
                .is_some_and(DirectLaneBinding::accepts_evidence)
        })
    }

    /// Emergency answers also need an active drain. A retired native owner
    /// cannot collect a new answer once the publication has been withdrawn.
    pub(crate) fn direct_lane_accepts_emergency_evidence(&self) -> bool {
        match self.evidence_consumer_publication() {
            Some(publication) => self
                .evidence_consumer_binding(&publication, false)
                .is_some(),
            None => self.direct_lane_evidence_drain(),
        }
    }

    /// Fence new legacy producers only after the publisher's ACK and readiness lease are gone.
    pub(crate) fn seal_legacy_evidence_for_shutdown(
        &self,
    ) -> Result<Option<Arc<DirectLaneBinding>>, DirectLaneDefer> {
        let binding = self
            .direct_lane
            .lock()
            .map_err(|_| DirectLaneDefer::Unbound)?;
        if !matches!(
            self.read_direct_lane_ack(),
            Err(DirectLaneDefer::AckMissing)
        ) {
            return Err(DirectLaneDefer::AckMismatch);
        }
        if let Some(binding) = binding.as_ref() {
            if binding.evidence_consumer.is_some() {
                return Err(DirectLaneDefer::AckMismatch);
            }
            #[cfg(unix)]
            if binding
                .workspace_readiness_lease
                .as_ref()
                .is_some_and(|lease| readiness_lease::held(&self.state_base, lease))
            {
                return Err(DirectLaneDefer::AckMismatch);
            }
            binding.legacy_evidence_sealed.store(true, Ordering::SeqCst);
        }
        Ok(binding.clone())
    }

    pub(crate) fn legacy_evidence_seal_holds(
        &self,
        sealed: Option<&Arc<DirectLaneBinding>>,
    ) -> bool {
        self.with_legacy_evidence_seal(sealed, || ()).is_some()
    }

    pub(crate) fn with_legacy_evidence_seal<T>(
        &self,
        sealed: Option<&Arc<DirectLaneBinding>>,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let binding = self.direct_lane.lock().ok()?;
        let same_binding = match (binding.as_ref(), sealed) {
            (Some(current), Some(sealed)) => Arc::ptr_eq(current, sealed),
            (None, None) => true,
            _ => false,
        };
        (same_binding
            && matches!(
                self.read_direct_lane_ack(),
                Err(DirectLaneDefer::AckMissing)
            ))
        .then(effect)
    }

    /// The store source the bound daemon's evidence writer runs with, when
    /// that daemon drains the evidence queue. The drain starts the writer
    /// with it to record what direct answers left behind.
    pub(crate) fn direct_lane_writer_source(&self) -> Option<String> {
        self.direct_lane.lock().ok().and_then(|binding| {
            binding
                .as_ref()
                .filter(|binding| binding.evidence_drain == Some(true))
                .and_then(|binding| binding.review.review_oauth_source.clone())
        })
    }

    pub(crate) fn evidence_consumer_publication(&self) -> Option<String> {
        self.attested_direct_binding()?.evidence_consumer.clone()
    }

    pub(crate) fn evidence_consumer_generation(&self) -> u64 {
        self.resident_generation
    }

    /// Authorize a single page against the current accepted binding and ACK.
    #[cfg(unix)]
    pub(crate) fn evidence_consumer_binding(
        &self,
        publication: &str,
        after_withdrawal: bool,
    ) -> Option<Arc<DirectLaneBinding>> {
        let bound = self.attested_direct_binding()?;
        let (binding, withdrawn) = if bound.evidence_consumer.as_deref() == Some(publication) {
            (bound, false)
        } else if after_withdrawal {
            (self.withdrawn_direct_binding(publication)?, true)
        } else {
            return None;
        };
        let lease = binding.workspace_readiness_lease.as_ref()?;
        if after_withdrawal {
            // An expired, malformed or foreign ACK is not proof of withdrawal.
            if !matches!(
                self.read_direct_lane_ack(),
                Err(DirectLaneDefer::AckMissing)
            ) {
                return None;
            }
            if readiness_lease::held(&self.state_base, lease) {
                return None;
            }
        } else {
            self.admit_binding_lease(&binding, Some(Instant::now()))
                .ok()?;
            if !readiness_lease::held(&self.state_base, lease) {
                return None;
            }
        }
        if withdrawn {
            return self.holds_withdrawn_binding(&binding).then_some(binding);
        }
        // The snapshot check takes the policy-state lock, which a concurrent
        // publication may hold while replacing the direct binding.
        self.direct_lane
            .lock()
            .ok()?
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
            .then_some(binding)
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) fn evidence_consumer_binding(
        &self,
        _publication: &str,
        _after_withdrawal: bool,
    ) -> Option<Arc<DirectLaneBinding>> {
        None
    }

    /// Admission of a settled workspace alone, with its binding.
    #[cfg(all(test, unix))]
    pub(crate) fn admit_direct_hook(
        &self,
        workspace: &str,
    ) -> Result<(Arc<AdmittedPolicySnapshot>, Arc<DirectLaneBinding>), DirectLaneDefer> {
        self.admit_direct(workspace, false, None)
    }

    /// Hook admission, which also covers a file-less directory the current
    /// ACK already holds, as the daemon's hook readiness does
    /// (`policy_store_direct_lane_subdirectory.rs`).
    pub(crate) fn admit_direct_hook_or_subdirectory(
        &self,
        workspace: &str,
    ) -> Result<(Arc<AdmittedPolicySnapshot>, Arc<DirectLaneBinding>), DirectLaneDefer> {
        self.admit_direct(workspace, true, None)
    }

    /// Hook admission for a caller that has already spent most of its budget.
    /// The ACK settle wait is capped by `deadline`, so a re-admission cannot
    /// outlive the answer it is refreshing.
    pub(crate) fn admit_direct_hook_or_subdirectory_by(
        &self,
        workspace: &str,
        deadline: Instant,
    ) -> Result<(Arc<AdmittedPolicySnapshot>, Arc<DirectLaneBinding>), DirectLaneDefer> {
        self.admit_direct(workspace, true, Some(deadline))
    }

    fn admit_direct(
        &self,
        workspace: &str,
        file_less_covered: bool,
        deadline: Option<Instant>,
    ) -> Result<(Arc<AdmittedPolicySnapshot>, Arc<DirectLaneBinding>), DirectLaneDefer> {
        let (snapshot, binding) = self.check_direct(workspace, file_less_covered, deadline)?;
        self.note_direct_lane_admitted(&binding);
        Ok((snapshot, binding))
    }

    fn check_direct(
        &self,
        workspace: &str,
        file_less_covered: bool,
        deadline: Option<Instant>,
    ) -> Result<(Arc<AdmittedPolicySnapshot>, Arc<DirectLaneBinding>), DirectLaneDefer> {
        let binding = self
            .attested_direct_binding()
            .ok_or(DirectLaneDefer::Unbound)?;
        let known = binding.workspaces.contains(workspace)
            || (file_less_covered
                && subdirectory::file_less_covered(&binding.workspaces, workspace));
        if !known {
            return Err(DirectLaneDefer::WorkspaceUnknown);
        }
        let snapshot = self.admit_binding_lease(&binding, deadline)?;
        if binding
            .inputs
            .iter()
            .any(|input| observe_input(&input.path) != input.stat)
        {
            return Err(DirectLaneDefer::InputChanged);
        }
        Ok((snapshot, binding))
    }

    /// The bound binding while its lease holds, for a hook that reads no
    /// policy input, such as the Claude permission notice lane.
    pub(crate) fn admit_direct_binding(&self) -> Result<Arc<DirectLaneBinding>, DirectLaneDefer> {
        let binding = self
            .attested_direct_binding()
            .ok_or(DirectLaneDefer::Unbound)?;
        self.admit_binding_lease(&binding, None)?;
        self.note_direct_lane_admitted(&binding);
        Ok(binding)
    }

    /// Read the structured-output view only while the direct-lane ACK and
    /// admitted snapshot still cover the requested generation.
    pub(crate) fn structured_output_binding(
        &self,
        generation: u64,
        policy_digest: &str,
        deadline: Option<Instant>,
    ) -> Option<Option<Value>> {
        let binding = self.attested_direct_binding()?;
        if binding.generation != generation || binding.policy_digest != policy_digest {
            return None;
        }
        self.admit_binding_lease(&binding, deadline).ok()?;
        if binding
            .inputs
            .iter()
            .any(|input| observe_input(&input.path) != input.stat)
        {
            return None;
        }
        self.note_direct_lane_admitted(&binding);
        Some(binding.structured_output_config.clone())
    }

    /// The admitted snapshot when `binding` matches it and the publisher's
    /// ACK lease for it is current.
    fn admit_binding_lease(
        &self,
        binding: &DirectLaneBinding,
        deadline: Option<Instant>,
    ) -> Result<Arc<AdmittedPolicySnapshot>, DirectLaneDefer> {
        let snapshot = self
            .current_admitted_snapshot()
            .map_err(|_| DirectLaneDefer::SnapshotUnavailable)?;
        if snapshot.generation != binding.generation
            || snapshot.policy_digest != binding.policy_digest
        {
            return Err(DirectLaneDefer::Unbound);
        }
        let (ack, waited) = self.settled_direct_lane_ack(binding, deadline)?;
        // The settle wait can sleep, so the lease is judged against the clock
        // after it, and after a wait the snapshot must still be the bound one.
        let now = now_ms().map_err(|_| DirectLaneDefer::SnapshotUnavailable)?;
        if ack.schema != DIRECT_LANE_ACK_SCHEMA
            || ack.generation != binding.generation
            || ack.policy_digest != binding.policy_digest
            || ack.evidence_consumer != binding.evidence_consumer
            || ack.lease_expires_at_ms > now.saturating_add(DIRECT_LANE_ACK_MAX_LEASE_MS)
        {
            return Err(DirectLaneDefer::AckMismatch);
        }
        if ack.lease_expires_at_ms <= now {
            return Err(DirectLaneDefer::AckExpired);
        }
        #[cfg(windows)]
        if binding.evidence_consumer.is_some()
            && !binding
                .windows_evidence_ack
                .try_lock()
                .is_ok_and(|state| *state == windows_evidence::AckState::Published)
        {
            return Err(DirectLaneDefer::AckMismatch);
        }
        if waited {
            let current = self
                .current_admitted_snapshot()
                .map_err(|_| DirectLaneDefer::SnapshotUnavailable)?;
            let still_bound = self.direct_lane.lock().ok().is_some_and(|lane| {
                lane.as_deref()
                    .is_some_and(|current| std::ptr::eq(current, binding))
            });
            if current.generation != binding.generation
                || current.policy_digest != binding.policy_digest
                || !still_bound
            {
                return Err(DirectLaneDefer::Unbound);
            }
            return Ok(current);
        }
        Ok(snapshot)
    }

    /// The publisher pushes its binding before writing its ACK. An older
    /// generation can delay only one hook. A consumer publication can change
    /// within one policy generation; hooks share a single settle deadline for
    /// that binding, so a missing replacement ACK cannot delay later hooks.
    fn settled_direct_lane_ack(
        &self,
        binding: &DirectLaneBinding,
        bound: Option<Instant>,
    ) -> Result<(DirectLaneAckV1, bool), DirectLaneDefer> {
        let mut ack = self.read_direct_lane_ack()?;
        let generation = binding.generation;
        let consumer_pending = |ack: &DirectLaneAckV1| {
            binding.evidence_consumer.is_some()
                && ack.generation == generation
                && ack.policy_digest == binding.policy_digest
                && ack.evidence_consumer != binding.evidence_consumer
        };
        let consumer_transition = consumer_pending(&ack);
        if ack.generation >= generation && !consumer_transition {
            return Ok((ack, false));
        }
        // A caller that is nearly out of budget waits for whatever is left of
        // it, and claims the generation's wait only if that is worth sleeping
        // on, so a hook with time to spare still gets the claim.
        let now = Instant::now();
        let max_settle = self.direct_lane_ack_settle();
        let settle = match bound {
            Some(bound) => bound
                .checked_duration_since(now)
                .unwrap_or_default()
                .min(max_settle),
            None => max_settle,
        };
        if settle.is_zero() || !live_publisher_ack(&ack) {
            return Ok((ack, false));
        }
        let deadline = if consumer_transition {
            let shared = binding
                .consumer_ack_settle_until
                .get_or_init(|| now + max_settle);
            (now + settle).min(*shared)
        } else if self
            .direct_lane_ack_wait
            .claimed
            .fetch_max(generation, Ordering::AcqRel)
            < generation
        {
            now + settle
        } else {
            return Ok((ack, false));
        };
        if deadline <= now {
            return Ok((ack, false));
        }
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok((ack, true));
            }
            std::thread::sleep(DIRECT_LANE_ACK_SETTLE_POLL.min(deadline - now));
            ack = self.read_direct_lane_ack()?;
            if ack.generation >= generation && !consumer_pending(&ack) {
                return Ok((ack, true));
            }
        }
    }

    /// How long this store's next hook waits for the ACK of the snapshot it is
    /// bound to.
    fn direct_lane_ack_settle(&self) -> Duration {
        #[cfg(test)]
        {
            let widened = self
                .direct_lane_ack_wait
                .settle_override_ms
                .load(Ordering::Acquire);
            if widened > 0 {
                return Duration::from_millis(widened);
            }
        }
        DIRECT_LANE_ACK_SETTLE
    }
}

/// Mirror the publisher's `Path.stat()` observation: symlinks are followed
/// and any error reads as absent.
#[cfg(unix)]
fn observe_input(path: &str) -> Option<DirectLaneStatV1> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    Some(DirectLaneStatV1 {
        mtime_ns: metadata
            .mtime()
            .checked_mul(1_000_000_000)?
            .checked_add(metadata.mtime_nsec())?,
        size: metadata.size(),
        ino: metadata.ino(),
        ctime_ns: metadata
            .ctime()
            .checked_mul(1_000_000_000)?
            .checked_add(metadata.ctime_nsec())?,
    })
}

/// On Windows, CPython's `win32_xstat` fills `st_ctime` with the creation
/// time and `st_ino` with the file ID; an ID wider than 64 bits never binds.
#[cfg(windows)]
fn observe_input(path: &str) -> Option<DirectLaneStatV1> {
    let stat = guard_runtime_windows_process::path_stat(std::path::Path::new(path)).ok()?;
    Some(DirectLaneStatV1 {
        mtime_ns: filetime_ns(stat.last_write_time)?,
        size: stat.size,
        ino: u64::try_from(stat.file_index).ok()?,
        ctime_ns: filetime_ns(stat.creation_time)?,
    })
}

#[cfg(not(any(unix, windows)))]
fn observe_input(_path: &str) -> Option<DirectLaneStatV1> {
    None
}

/// CPython's `LARGE_INTEGER_to_time_t_nsec`: `FILETIME` ticks since 1601 as
/// Unix seconds and nanoseconds, each truncated toward zero, then joined as
/// `st_*_ns` joins them.
#[cfg_attr(not(windows), allow(dead_code))]
fn filetime_ns(ticks: u64) -> Option<i64> {
    const TICKS_PER_SECOND: i64 = 10_000_000;
    const SECONDS_BETWEEN_EPOCHS: i64 = 11_644_473_600;
    let ticks = i64::try_from(ticks).ok()?;
    let seconds = ticks / TICKS_PER_SECOND - SECONDS_BETWEEN_EPOCHS;
    let nanoseconds = (ticks % TICKS_PER_SECOND) * 100;
    seconds.checked_mul(1_000_000_000)?.checked_add(nanoseconds)
}

#[path = "policy_store_direct_lane_reopen.rs"]
mod reopen;

#[path = "policy_store_direct_lane_attested.rs"]
mod attested;
pub(super) use attested::ReplacedDirectLane;

#[cfg(any(unix, windows))]
#[path = "policy_store_direct_lane_readiness_lease.rs"]
mod readiness_lease;

#[path = "policy_store_direct_lane_subdirectory.rs"]
pub(crate) mod subdirectory;

#[cfg(windows)]
#[path = "policy_store_direct_lane_windows_evidence.rs"]
mod windows_evidence;

#[path = "policy_store_direct_lane_review.rs"]
mod review;
pub(crate) use review::{DirectLaneReviewFacts, HOOK_DIRECT_REVIEW_FACTS_FEATURE};

#[cfg(all(test, unix))]
#[path = "policy_store_direct_lane_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "policy_store_direct_lane_input_tests.rs"]
mod direct_lane_input_tests;
