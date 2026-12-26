//! Effect audit records, effect policy, harness profiles and path classes
//! (`contracts/effects/*.v1.schema.json`). Every type refuses unknown fields.

use serde::{Deserialize, Serialize};

use crate::effect_model::{EffectClassId, EffectClassV1, EffectTier, EnforcementMode, Sha256Hex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectRecordSchemaVersion {
    #[serde(rename = "guard.effect-record.v1")]
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectRecordKind {
    Crossing,
    Authorization,
    DeniedAttempt,
    ContainedSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectVerdict {
    Performed,
    Contained,
    Held,
    Released,
    Denied,
    Blocked,
    ProposalRecorded,
    Failed,
}

/// One hash-chained audit record (`effect-record.v1`). Identities are digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectRecordV1 {
    pub schema_version: EffectRecordSchemaVersion,
    pub sequence: u64,
    pub previous_record_digest: Option<Sha256Hex>,
    pub recorded_at: String,
    pub mode: EnforcementMode,
    pub kind: EffectRecordKind,
    pub session_digest: Sha256Hex,
    pub harness: String,
    pub tool_call_digest: Option<Sha256Hex>,
    pub effect_class: EffectClassId,
    pub tier: EffectTier,
    pub verdict: EffectVerdict,
    pub effect_key: Option<Sha256Hex>,
    pub effect_digest: Option<Sha256Hex>,
    pub target_digest: Option<Sha256Hex>,
    pub credential_digest: Option<Sha256Hex>,
    pub conditions_verified: Vec<String>,
    pub bytes_out: u64,
    pub bytes_in: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_classes: Option<Vec<PathClassId>>,
}

impl EffectRecordV1 {
    /// Cross-field rules the schema states.
    pub fn check(&self) -> Result<(), &'static str> {
        self.within_bounds()?;
        match self.kind {
            EffectRecordKind::ContainedSummary => {
                if self.tier != EffectTier::Contained
                    || !matches!(
                        self.verdict,
                        EffectVerdict::Contained | EffectVerdict::Failed
                    )
                    || self.bytes_out != 0
                {
                    return Err("effect_record_contained_summary_crossed");
                }
            }
            EffectRecordKind::Crossing | EffectRecordKind::Authorization => {
                if self.effect_key.is_none() || self.effect_digest.is_none() {
                    return Err("effect_record_crossing_unbound");
                }
            }
            EffectRecordKind::DeniedAttempt => {}
        }
        if self.verdict == EffectVerdict::Released
            && (self.kind != EffectRecordKind::Authorization
                || self.tier != EffectTier::HeldCrossing)
        {
            return Err("effect_record_release_not_held_authorization");
        }
        if self.sequence == 0 && self.previous_record_digest.is_some()
            || self.sequence > 0 && self.previous_record_digest.is_none()
        {
            return Err("effect_record_chain_broken");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectPolicySchemaVersion {
    #[serde(rename = "guard.effect-policy.v1")]
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectPolicySource {
    BuiltIn,
    Local,
    Organization,
}

/// A rule outcome, from least to most strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectPolicyOutcome {
    Silent,
    Notify,
    Held,
    Denied,
}

impl EffectPolicyOutcome {
    /// The outcome a tier has when no rule applies.
    pub fn default_for(tier: EffectTier) -> Self {
        match tier {
            EffectTier::Contained | EffectTier::RoutineCrossing => Self::Silent,
            EffectTier::HeldCrossing => Self::Held,
            EffectTier::Denied => Self::Denied,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectPolicyRuleV1 {
    pub id: String,
    pub classes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_digests: Option<Vec<Sha256Hex>>,
    pub outcome: EffectPolicyOutcome,
}

/// Rules over classes and targets (`effect-policy.v1`). No rule names a tool or a command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectPolicyV1 {
    pub schema_version: EffectPolicySchemaVersion,
    pub id: String,
    pub source: EffectPolicySource,
    pub rules: Vec<EffectPolicyRuleV1>,
}

/// Whether a rule may give `class` this outcome. Tightening is always allowed.
/// Relaxing below the tier's default needs a relaxable class and never applies
/// to a denied tier or to `unknown`.
pub fn policy_outcome_permitted(class: &EffectClassV1, outcome: EffectPolicyOutcome) -> bool {
    if outcome >= EffectPolicyOutcome::default_for(class.tier) {
        return true;
    }
    class.relaxable && class.tier != EffectTier::Denied && !class.id.is_unknown()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HarnessProfileSchemaVersion {
    #[serde(rename = "guard.harness-profile.v1")]
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessPlatform {
    Macos,
    Linux,
    Windows,
}

/// How tool calls reach the box, in order of preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessDelivery {
    SessionEnvelope,
    ShellInterposition,
    HookRewrite,
    /// The legacy fallback; violates D4 and cannot carry an enforced claim alone.
    ReceiptReissue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessPublisherV1 {
    pub name: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxToggleMechanism {
    ConfigKey,
    LaunchFlag,
    Environment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxToggleV1 {
    pub mechanism: SandboxToggleMechanism,
    pub name: String,
    pub value: String,
}

/// How far Guard has checked that a harness's own sandbox and Guard's box
/// coexist (GSB-T050). Anything short of a live check keeps the harness from
/// a clean label: it only ever adds a reason, never removes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxCoexistence {
    /// The harness has no sandbox of its own, checked against its release.
    NotApplicable,
    /// The switch was run against a live session of the harness.
    SwitchLiveChecked,
    /// The switch is named in the harness's documentation and not yet run.
    SwitchDocumented,
    /// Nothing about the harness's sandbox has been checked.
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HarnessOwnSandboxV1 {
    pub present: bool,
    pub disable_when_guard_boxed: Option<SandboxToggleV1>,
    /// Record of the coexistence check. A profile that omits it reads as
    /// [`SandboxCoexistence::Unchecked`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coexistence: Option<SandboxCoexistence>,
}

impl HarnessOwnSandboxV1 {
    /// The coexistence record, `Unchecked` when the profile has none.
    pub fn coexistence_or_unchecked(&self) -> SandboxCoexistence {
        self.coexistence.unwrap_or(SandboxCoexistence::Unchecked)
    }
}

/// What a harness does with a tool call when Guard's hook fails (S7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookFailureBehavior {
    /// The harness runs the call anyway.
    FailOpen,
    /// The harness refuses the call.
    FailClosed,
    /// Not measured or documented. Counts as fail-open wherever it is read.
    Unknown,
}

impl HookFailureBehavior {
    /// Whether the harness may run the call without Guard's answer. Unknown
    /// is treated as open: only a recorded refusal closes the failure mode.
    pub fn may_run_unmediated(self) -> bool {
        self != Self::FailClosed
    }
}

/// What the harness does when the hook times out, crashes, answers with
/// output it cannot read, or is not installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookFailureV1 {
    pub timeout: HookFailureBehavior,
    pub crash: HookFailureBehavior,
    pub malformed: HookFailureBehavior,
    pub missing: HookFailureBehavior,
}

impl HookFailureV1 {
    /// A record that measures nothing.
    pub const UNKNOWN: Self = Self {
        timeout: HookFailureBehavior::Unknown,
        crash: HookFailureBehavior::Unknown,
        malformed: HookFailureBehavior::Unknown,
        missing: HookFailureBehavior::Unknown,
    };

    /// Whether any failure mode lets the call run without Guard's answer.
    pub fn any_fail_open(&self) -> bool {
        [self.timeout, self.crash, self.malformed, self.missing]
            .into_iter()
            .any(HookFailureBehavior::may_run_unmediated)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BuiltInToolKind {
    FileRead,
    FileWrite,
    FileEdit,
    Search,
    Fetch,
    Shell,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltInToolFieldsV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltInToolV1 {
    pub name: String,
    pub kind: BuiltInToolKind,
    pub fields: BuiltInToolFieldsV1,
}

/// The source a harness stamps on a tool server it runs in its own process.
/// Only in-process servers can carry host UI tools: a server a user or
/// project configures reports its own source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostUiServerSource {
    Sdk,
}

/// One in-process server and the tools on it that only show, read or label
/// the harness's own state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostUiServerV1 {
    pub server: String,
    pub source: HostUiServerSource,
    pub tools: Vec<String>,
}

/// A harness profile (`harness-profile.v1`): evidence for the conformance kit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HarnessProfileV1 {
    pub schema_version: HarnessProfileSchemaVersion,
    pub id: String,
    pub harness: String,
    pub publisher: HarnessPublisherV1,
    pub platforms: Vec<HarnessPlatform>,
    pub delivery: Vec<HarnessDelivery>,
    pub state_locations: Vec<String>,
    pub provider_hosts: Vec<String>,
    pub own_sandbox: HarnessOwnSandboxV1,
    pub built_in_tools: Vec<BuiltInToolV1>,
    /// What the harness does when Guard's hook fails (GSR-T070). A profile
    /// that omits it reads as unknown for every failure mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_failure: Option<HookFailureV1>,
    /// Host UI tools (GSB-T057). Guard reads them only from the profiles
    /// built into it, never from a profile a user supplies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_ui_tools: Vec<HostUiServerV1>,
}

impl HarnessProfileV1 {
    /// The hook-failure record, unknown for every mode when the profile has none.
    pub fn hook_failure_or_unknown(&self) -> HookFailureV1 {
        self.hook_failure.unwrap_or(HookFailureV1::UNKNOWN)
    }

    /// Whether a delivery route other than receipt and re-issue exists. A
    /// profile without one can never be reported enforced.
    pub fn has_direct_delivery(&self) -> bool {
        self.delivery
            .iter()
            .any(|route| *route != HarnessDelivery::ReceiptReissue)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathClassesSchemaVersion {
    #[serde(rename = "guard.path-classes.v1")]
    V1,
}

/// The closed set of path classes. Records store a class, never a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PathClassId {
    Root,
    Toolchain,
    BoxCache,
    Secret,
    HostTrigger,
    UserConfig,
    ShellProfile,
    LaunchItem,
    GuardState,
    OtherAppData,
    OutsideRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoxAccess {
    ReadWriteJournaled,
    ReadOnly,
    BoxOwned,
    Denied,
}

impl PathClassId {
    /// The only access a box may have to this class.
    pub fn required_access(self) -> BoxAccess {
        match self {
            Self::Root => BoxAccess::ReadWriteJournaled,
            Self::Toolchain => BoxAccess::ReadOnly,
            Self::BoxCache => BoxAccess::BoxOwned,
            Self::Secret
            | Self::HostTrigger
            | Self::UserConfig
            | Self::ShellProfile
            | Self::LaunchItem
            | Self::GuardState
            | Self::OtherAppData
            | Self::OutsideRoot => BoxAccess::Denied,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathClassV1 {
    pub id: PathClassId,
    pub box_access: BoxAccess,
    pub patterns: Vec<String>,
}

/// The path class table (`path-classes.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathClassesV1 {
    pub schema_version: PathClassesSchemaVersion,
    pub classes: Vec<PathClassV1>,
}

impl PathClassesV1 {
    /// Every class carries the only access the box may have to it.
    pub fn check(&self) -> Result<(), &'static str> {
        self.within_bounds()?;
        if self
            .classes
            .iter()
            .all(|class| class.box_access == class.id.required_access())
        {
            Ok(())
        } else {
            Err("path_class_access_mismatch")
        }
    }
}
