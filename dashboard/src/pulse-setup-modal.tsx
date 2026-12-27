import { useCallback, useEffect, useRef, useState } from "react";
import { HiMiniXMark } from "react-icons/hi2";
import { ActionButton, SectionLabel } from "./approval-center-primitives";
import {
  authorizeApprovalGatePulseSetup,
  beginApprovalGatePulseEnrollment,
  confirmApprovalGatePulseEnrollment,
  fetchWithGuardAuth,
  type GuardPulseEnrollment,
} from "./guard-api";
import type { GuardPulseSettingsPayload } from "./guard-types";
import { presentPulseConfirmation } from "./pulse-confirmation";
import {
  waitForPulseApproval,
  type PulseApprovalStatus,
  type PulseMinTier,
} from "./pulse-approval";
import { GuardModalLayer } from "./guard-modal-layer";
import { PulseConnectStep, type PulseCooldown } from "./pulse-connect-step";
import {
  ErrorNote,
  Field,
  PULSE_INPUT_CLASS as INPUT_CLASS,
  PULSE_LABEL_CLASS as LABEL_CLASS,
} from "./pulse-setup-parts";

export { PULSE_SITE_URL, pulseCooldownLabel } from "./pulse-setup-parts";

const ENROLLMENT_OUTCOME_MESSAGES = {
  rejected: "The enrollment was rejected in the YID app.",
  expired: "The enrollment was not approved within 15 minutes. Try again.",
  error: "Guard couldn't reach Yanez Pulse. Check your internet connection and try again.",
  cancelled: "Pulse setup was cancelled.",
} as const;

type SetupStep = "confirm" | "connect" | "approve" | "verifying" | "recovery";

/**
 * Whether the setup window may close. Not while Guard is finishing setup
 * ("verifying"): Pulse turns on when that call returns, with a recovery code
 * shown only once, so closing then would lose the code. Not while the code is
 * shown either: only "I saved it" closes the window then.
 */
export function pulseSetupCanClose(step: SetupStep, startingEnrollment = false): boolean {
  // Not while step 2 is starting the enrollment: that call cannot be stopped
  // from here. The wait for the YID app that follows can: closing during it
  // cancels setup.
  if (startingEnrollment) return false;
  return step !== "verifying" && step !== "recovery";
}

type EnrollmentOutcome = Exclude<PulseApprovalStatus, "pending">;

/** The calls one enrollment makes, so the flow can run without a mounted window in tests. */
export type PulseEnrollmentSteps = {
  begin: () => Promise<GuardPulseEnrollment>;
  /** Whether the setup window is still open. */
  isOpen: () => boolean;
  started: (enrollment: GuardPulseEnrollment) => void;
  wait: (enrollment: GuardPulseEnrollment) => Promise<EnrollmentOutcome>;
  verifying: () => void;
  /** Turns Pulse on and returns the one-time recovery code. */
  confirm: (requestId: string) => Promise<string>;
};

/**
 * Start Pulse setup, wait for the YID app and confirm. The window must still be
 * open at each step: if it was closed while a call was in flight, the flow
 * stops before it waits or confirms, so Pulse never turns on without the
 * recovery code being shown. Returns the recovery code, or null when the window
 * was closed.
 */
export async function runPulseEnrollment(steps: PulseEnrollmentSteps): Promise<string | null> {
  const enrollment = await steps.begin();
  if (!steps.isOpen()) return null;
  steps.started(enrollment);
  const outcome = await steps.wait(enrollment);
  if (outcome !== "approved") throw new Error(ENROLLMENT_OUTCOME_MESSAGES[outcome]);
  if (!steps.isOpen()) return null;
  steps.verifying();
  return steps.confirm(enrollment.request_id);
}

const STEP_TEXT: Record<SetupStep, { label: string; title: string; description: string }> = {
  confirm: {
    label: "Step 1 of 3",
    title: "Confirm your approval password",
    description: "Guard needs your approval password before you connect the YID app.",
  },
  connect: {
    label: "Step 2 of 3",
    title: "Connect the YID app",
    description: "Scan the code with your phone, create an agent key for HOL Guard in the YID app and paste it here.",
  },
  approve: {
    label: "Step 3 of 3",
    title: "Approve in the YID app",
    description: "Open the YID app, check the match code and approve with a face scan.",
  },
  verifying: {
    label: "Step 3 of 3",
    title: "Approve in the YID app",
    description: "Open the YID app, check the match code and approve with a face scan.",
  },
  recovery: {
    label: "Done",
    title: "Save your recovery code",
    description: "Pulse is now your approval factor. Keep this code offline: with your approval password it turns Pulse off if you lose the YID app.",
  },
};

/** Pulse setup in the same three-step window as the authenticator setup. */
export function PulseSetupModal(props: {
  totpEnabled: boolean;
  onSettingsPayload: (payload: GuardPulseSettingsPayload) => void;
  onRefreshRequired: () => void;
  onClose: () => void;
}) {
  const [step, setStep] = useState<SetupStep>("confirm");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [agentKey, setAgentKey] = useState("");
  const [cooldown, setCooldown] = useState<PulseCooldown>(0);
  const [minTier, setMinTier] = useState<PulseMinTier>("medium");
  const [enrollment, setEnrollment] = useState<GuardPulseEnrollment | null>(null);
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [startingEnrollment, setStartingEnrollment] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const cancelWait = useRef<AbortController | null>(null);
  const open = useRef(true);

  // Closing the window stops the wait for the YID app, and stops a setup call
  // still in flight from going on to wait or confirm.
  useEffect(() => {
    open.current = true;
    return () => {
      open.current = false;
      cancelWait.current?.abort();
    };
  }, []);

  const run = useCallback(async (action: () => Promise<void>) => {
    setPending(true);
    setError(null);
    try {
      await action();
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Pulse setup failed.");
    } finally {
      setPending(false);
    }
  }, []);

  const handleConfirm = useCallback(() => run(async () => {
    await authorizeApprovalGatePulseSetup({
      approval_password: password,
      approval_totp_code: props.totpEnabled ? totpCode.trim() : undefined,
    });
    setPassword("");
    setTotpCode("");
    setStep("connect");
  }), [password, props.totpEnabled, run, totpCode]);

  const handleConnect = useCallback(() => run(async () => {
    try {
      const code = await runPulseEnrollment({
        begin: async () => {
          setStartingEnrollment(true);
          try {
            const response = await beginApprovalGatePulseEnrollment({ pulse_agent_key: agentKey.trim(), min_tier: minTier });
            // The key is now in Guard's secret store; drop it from page memory.
            setAgentKey("");
            return response.pulse_enrollment;
          } finally {
            setStartingEnrollment(false);
          }
        },
        isOpen: () => open.current,
        started: (started) => {
          setEnrollment(started);
          setStep("approve");
        },
        wait: (started) => {
          const controller = new AbortController();
          cancelWait.current = controller;
          return waitForPulseApproval(
            fetchWithGuardAuth,
            { requestId: started.request_id, matchCode: started.match_code, decideBy: started.decide_by },
            controller.signal,
          );
        },
        verifying: () => setStep("verifying"),
        confirm: async (requestId) => {
          const confirmation = await confirmApprovalGatePulseEnrollment({
            request_id: requestId,
            cooldown_seconds: cooldown,
          });
          return presentPulseConfirmation(
            confirmation,
            (recovery) => {
              setRecoveryCode(recovery);
              setStep("recovery");
            },
            props.onSettingsPayload,
            () => {
              setError("Pulse is on. Save your recovery code, then reload settings to see the updated state.");
              props.onRefreshRequired();
            },
          );
        },
      });
      if (code === null) return;
      setRecoveryCode(code);
      setStep("recovery");
    } catch (failure) {
      // Back to step 2: for 15 minutes after step 1, trying again needs only the key.
      setEnrollment(null);
      setStep("connect");
      throw failure;
    } finally {
      cancelWait.current = null;
    }
  }), [agentKey, cooldown, minTier, props, run]);

  const text = STEP_TEXT[step];
  const onEnter = (ready: boolean, action: () => void) => (event: { key: string }) => {
    if (event.key === "Enter" && ready && !pending) action();
  };
  const confirmReady = password.trim().length > 0 && (!props.totpEnabled || totpCode.trim().length > 0);
  const connectReady = agentKey.trim().length > 0;

  const closeUnlessShowingCode = () => {
    if (pulseSetupCanClose(step, startingEnrollment)) props.onClose();
  };

  return (
    <GuardModalLayer ariaLabel="Set up Yanez Pulse" onClose={closeUnlessShowingCode} panelClassName="w-full max-w-3xl">
      <div className="max-h-[90vh] overflow-y-auto rounded-3xl border border-brand-blue/15 bg-white shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-100 px-6 py-5">
          <div>
            <SectionLabel>Yanez Pulse setup</SectionLabel>
            <p className="mt-2 text-xs font-medium uppercase tracking-[0.16em] text-slate-500">{text.label}</p>
            <h3 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">{text.title}</h3>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600">
              {step === "confirm" && props.totpEnabled
                ? "Guard needs your approval password and a current authenticator code before you connect the YID app."
                : text.description}
            </p>
          </div>
          <button
            type="button"
            onClick={closeUnlessShowingCode}
            hidden={!pulseSetupCanClose(step, startingEnrollment)}
            className="inline-flex h-11 w-11 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-500 transition-colors hover:bg-slate-50 hover:text-brand-dark"
            aria-label="Close Pulse setup"
          >
            <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {step === "confirm" ? (
          <div className="space-y-4 p-6">
            <Field label="Approval password">
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                onKeyDown={onEnter(confirmReady, handleConfirm)}
                className={INPUT_CLASS}
              />
            </Field>
            {props.totpEnabled ? (
              <Field label="Authenticator code">
                <input
                  type="text"
                  inputMode="numeric"
                  pattern="[0-9]*"
                  maxLength={6}
                  autoComplete="one-time-code"
                  value={totpCode}
                  onChange={(event) => setTotpCode(event.target.value)}
                  onKeyDown={onEnter(confirmReady, handleConfirm)}
                  placeholder="123456"
                  className="mt-2 min-h-12 w-full rounded-xl border border-slate-200 bg-white px-3 text-center text-lg font-semibold tracking-[0.35em] text-brand-dark focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
                />
              </Field>
            ) : null}
            <ErrorNote message={error} />
            <ActionButton onClick={handleConfirm} disabled={pending || !confirmReady}>
              {pending ? "Checking..." : "Continue"}
            </ActionButton>
          </div>
        ) : null}

        {step === "connect" ? (
          <PulseConnectStep
            agentKey={agentKey}
            onAgentKeyChange={setAgentKey}
            minTier={minTier}
            onMinTierChange={setMinTier}
            cooldown={cooldown}
            onCooldownChange={setCooldown}
            error={error}
            pending={pending}
            ready={connectReady}
            onSubmit={handleConnect}
            onBack={() => { setError(null); setStep("confirm"); }}
          />
        ) : null}

        {(step === "approve" || step === "verifying") && enrollment !== null ? (
          <div className="space-y-4 p-6">
            <div className="rounded-2xl border border-slate-100 bg-slate-50/70 p-4">
              <p className={LABEL_CLASS}>Match code</p>
              <p className="mt-2 font-mono text-3xl font-semibold tracking-[0.35em] text-brand-dark">{enrollment.match_code}</p>
              <p className="mt-2 text-xs text-slate-500">
                The YID app shows the same code for identity {enrollment.yid_hint}. Approve only if they match.
              </p>
            </div>
            <p role="status" className="text-sm text-brand-dark">
              {step === "verifying"
                ? "Approved in the YID app. Checking the approval..."
                : "Waiting for your approval. Guard checks every 10 seconds, for up to 15 minutes."}
            </p>
            {step === "approve" ? (
              <>
                <p className="text-xs text-slate-500">If a face scan isn&apos;t accepted, just scan again.</p>
                <ActionButton variant="outline" onClick={() => cancelWait.current?.abort()}>Cancel</ActionButton>
              </>
            ) : null}
          </div>
        ) : null}

        {step === "recovery" && recoveryCode !== null ? (
          <div className="space-y-4 p-6">
            <div role="alert" className="rounded-2xl border border-brand-attention/20 bg-brand-attention/[0.06] p-4">
              <p className={LABEL_CLASS}>Recovery code</p>
              <p className="mt-2 font-mono text-lg tracking-wider text-brand-dark">{recoveryCode}</p>
              <p className="mt-2 text-xs text-slate-600">Guard will not show it again.</p>
            </div>
            <ErrorNote message={error} />
            <ActionButton onClick={props.onClose}>I saved it</ActionButton>
          </div>
        ) : null}
      </div>
    </GuardModalLayer>
  );
}
