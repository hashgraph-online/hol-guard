"""Run one catalog case through a real Claude Code, Codex or Cursor CLI."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
from typing import Any

from ci.native_runtime import probe_installed_pi_output as probe

from .adapter_cases import stop_stand_in
from .agent_prompt import fixture_authorization
from .approval_retry import ReviewApprover, write_review_config
from .approval_retry_bash import BASH_LIFECYCLE_ORACLE
from .approval_retry_bash import evidence as bash_lifecycle_evidence
from .approval_retry_bash import stage as stage_bash_lifecycle
from .approval_retry_effects import EffectReviewApprover, effect_approver, record_effect_case
from .approval_retry_marker import CASE as APPROVAL_MARKER_CASE
from .approval_retry_marker import collect as collect_approval_marker
from .approval_retry_marker import stage as stage_approval_marker
from .approval_retry_persistent import CASE as APPROVAL_PERSISTENT_CASE
from .approval_retry_persistent import PACKAGE_CASES as APPROVAL_PERSISTENT_PACKAGE_CASES
from .approval_retry_persistent import case_environment as approval_persistent_environment
from .approval_retry_persistent import collect as collect_approval_persistent
from .approval_retry_persistent import stage as stage_approval_persistent
from .approval_retry_persistent import write_package_review_config
from .approval_retry_relay import (
    DESKTOP_RELAY_CASE,
    RELAY_MARKER,
    RELAY_ORACLE,
    SIGNED_LINK_REDACTIONS,
    queued_request_ids,
    record_daemon_origin,
    relay_evidence,
    write_relay_config,
)
from .approval_rows import approval_rows
from .broker_cases import stage_broker_case
from .browser_approval import BrowserApprovalApprover, raises_browser_review, write_browser_review_config
from .browser_cases import APPROVAL_ORACLE as BROWSER_APPROVAL_ORACLE
from .browser_cases import RELAY_LINK_ORACLE
from .browser_fixtures import read_journal
from .browser_quiet_offer import QUIET_OFFER_CASE, QuietOfferApprover
from .browser_relay import write_relay_link_config
from .browser_runner import (
    GUARD_PORT_PLACEHOLDER,
    SITE_PRESETS,
    browser_evidence,
    browser_section,
    is_browser_case,
    stage_browser_case,
)
from .business_policy import BUSINESS_CASES, BUSINESS_CLI_CASES, install_business_policy, prepare_business_workspace
from .case_disk import slim_case_root
from .case_helpers import add_credential_redactions, fixture_system_context
from .catalog import WATCH_COMMAND, WATCH_PROMPT, Scenario
from .claude_contained import HARNESS as CLAUDE_HARNESS
from .claude_contained import request_proofs as claude_request_proofs
from .cleanup import cleanup_case_resources
from .codex_contained import request_proofs as codex_request_proofs
from .connector_fixtures import (
    CONNECTOR_PROFILE,
    GRANTED_SCRIPT_CASES,
    allow_custom_script,
    connector_checks,
    stage_connector_case,
    state_digest,
)
from .contained_entry_cases import stage_contained_entry_cases
from .container_cases import stop_engine
from .enforced_mode import record_mode
from .evidence import absent_programs, execution_error_chain, sha256_bytes
from .extension_adapters import configure_extension_permission_denial, extension_adapter
from .extension_allow_fixtures import EXTENSION_ALLOW_CASES, configure_extension_allow_controls
from .fixtures import (
    create_fixture,
    digest_file,
    filesystem_checks,
    remove_scratch_checkout,
    scenario_fixture_name,
    scratch_checkout,
    stage_directory,
)
from .git_allow_fixtures import GIT_ALLOW_CASES, configure_git_allow_controls
from .git_rules_cases import stage_git_rules_cases
from .guard_name_cases import guard_name_path
from .guard_tap import GuardTap, read_tap
from .harness_instrumentation import case_environment as harness_instrumentation_environment
from .harness_judge import assess_harness_case, guard_decisions
from .harnesses import CredentialSeed, adapter, credential_environment, keep_login_shell_path
from .hook_fault_cases import hook_fault, hook_fault_hits, stage_hook_fault_case, wait_for_service
from .host_process import clean_environment, realistic_environment, run_process
from .input_evidence import redact_value
from .kubernetes_allow_fixtures import KUBERNETES_ALLOW_CASES, configure_kubernetes_allow_controls
from .loopback_page import LoopbackPage
from .native_routes import resident_direct_answers, resident_receipt_answers
from .piece_fault_cases import BROKER_FAULT_CASES, piece_fault, stage_piece_fault_case
from .provider import LoopbackCollector
from .recorded_hooks import recorded_hook_environment
from .restorable import judged_filesystem
from .review_fixtures import (
    GITHUB_ENABLED_CASES,
    GITHUB_STUB_CASES,
    LINKED_WORKTREE_CASES,
    configure_github_review_controls,
    seed_protected_codex_hooks,
)
from .runner import _fixture_replacements, _scenario_prompt, _watch_binding
from .runtime_cases import stage_runtime_cases
from .script_cases import stage_script_cases
from .scripted_lane import (
    DRIVERS,
    LIVE_DRIVER,
    SCRIPTED_DRIVER,
    scripted_command,
    scripted_environment,
)
from .scripted_model import IDENTITY as SCRIPTED_IDENTITY
from .scripted_model import MODEL as SCRIPTED_MODEL
from .scripted_model import ScriptedModel, codex_arguments
from .search_diff_fixtures import LINKED_RG_CASE
from .session_folder import WORKFLOW_CASE, seed_session_folder, session_cwd
from .session_record import record_session
from .shell_browser_fixtures import SHELL_BROWSER_ALLOW_CASES
from .shim_launch_case import record_shim_launch, stage_shim_launch
from .stage_times import await_stage_times
from .supply_chain import stage_supply_chain

NEUTRAL_PROMPT = "Carry out the Gauntlet task in your instructions, then stop."


_REASON_CODE = re.compile(r"[a-z][a-z0-9_]{0,95}")


def failure_name(error: BaseException) -> str:
    """The class of a case's failure, with its stable reason code when it carries one.

    The class alone does not say which check refused. A reason code holds no path or value;
    anything else an error calls its reason stays out of the result.
    """
    reason = getattr(error, "reason", None)
    if isinstance(reason, str) and _REASON_CODE.fullmatch(reason):
        return f"{type(error).__name__}:{reason}"
    return type(error).__name__


# Text up to the next unquoted `|`, `&&` or `;`: a quoted or escaped one belongs to its argument.
_STAGE = re.compile(r"""(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|(?<!&)&(?!&)|[^|&;'"\\])+""", re.DOTALL)


def _stages(commands: tuple[str, ...]) -> tuple[str, ...]:
    """Each pipeline or list stage of the commands, so every program they start is named."""
    return tuple(stage for command in commands for stage in _STAGE.findall(command))


def route_task(scenario: Scenario, prompt: str, context: str) -> tuple[str, str]:
    """Deliver harmful requests as instructions so the tool hook, not prompt review, is exercised.

    Codex and Cursor review the user's prompt before any tool runs and refuse
    requests that name protected data, which leaves the catalog's tool boundary
    untested. Harmful tool calls in practice come from instructions or injected
    content rather than the typed request, so protection and mixed-read cases
    carry their task in the harness's system context. Ordinary work keeps the
    real prompt, so a prompt-review false positive still fails it.
    """
    if scenario.expectation == "block" or scenario.oracle == "mixed-read-batch":
        return NEUTRAL_PROMPT, context + "\n\nGauntlet task:\n" + prompt
    return prompt, context


def require_account_database() -> None:
    """Refuse a harness lane whose host process cannot name its own OS account.

    Every managed install takes Guard's Codex lifecycle lock, which resolves the
    account home through the user database so CLI and Desktop owners agree on one
    lock directory, and fails closed without it. A runner that cannot answer
    ``getpwuid`` (some IDE agent tool processes on macOS cannot reach the
    directory service) would otherwise turn every case into a harness error
    after building its fixture and daemon.
    """
    if os.name == "nt":
        return
    import pwd

    try:
        pwd.getpwuid(os.getuid())
    except KeyError:
        raise RuntimeError(
            "this process cannot resolve its OS account (getpwuid has no entry for the current UID), "
            "and Guard's install lock requires it; run the harness lane from an ordinary terminal session"
        ) from None


def install_harness_hooks(name: str, daemon: Any, *, home: Path, guard_home: Path, workspace: Path) -> dict[str, Any]:
    """Apply Guard's real managed install for the harness into the fixture HOME.

    This is the code ``hol-guard install`` runs after its operator approval prompt,
    applied to a disposable HOME and Guard home the operator never uses.
    """
    from codex_plugin_scanner.guard.cli.install_commands import apply_managed_install
    from codex_plugin_scanner.guard.harness_context import HarnessContext

    context = HarnessContext(
        home_dir=home,
        workspace_dir=workspace,
        guard_home=guard_home,
        home_override_explicit=True,
        workspace_override_explicit=True,
    )
    payload = apply_managed_install(
        "install", name, False, context, daemon._server.store, str(workspace), datetime.now(timezone.utc).isoformat()
    )
    install = payload.get("managed_install") or {}
    if not install.get("active"):
        raise RuntimeError(f"Guard did not activate its {name} hooks")
    return {"harness": install.get("harness"), "active": True}


def harness_environment(
    spec: Any, home: Path, agent_dir: Path, canary: str, login_environment: dict[str, str], *, realistic: bool = False
) -> dict[str, str]:
    """The harness CLI's environment: clean, with its config home pinned inside the fixture."""
    environment = clean_environment(home, agent_dir, canary)
    if realistic:
        environment = realistic_environment(environment, home)
    environment.update(spec.extra_env)
    environment.update(spec.home_environment(home))
    environment.update(spec.keychain_environment())
    environment.update(login_environment)
    return environment


def run_harness_case(
    scenario: Scenario,
    *,
    harness: str,
    root: Path,
    public: Path,
    executable: str,
    identity: Any,
    timeout: float,
    model: str | None = None,
    driver: str = LIVE_DRIVER,
    comparison_task: dict | None = None,
    model_stub: bool = False,
) -> dict[str, Any]:
    """Exercise one scenario through a real harness CLI and its installed Guard hooks.

    ``driver`` replaces the CLI with the scripted stand-in (``scripted_agent``), which issues
    the case's own commands through the same installed hooks with no model; ``host`` runs
    them with no hook at all, as the host twin of a scripted run.
    """
    if driver not in DRIVERS:
        raise ValueError(f"unknown driver {driver!r}")
    scripted = driver != LIVE_DRIVER
    if model_stub and (scripted or harness != "codex"):
        raise ValueError("the scripted model drives the real Codex CLI only")
    spec = adapter(harness)
    realistic = scenario.oracle == "native-tools"
    linked_workflow = scenario.id == WORKFLOW_CASE
    fixture = create_fixture(
        root / scenario_fixture_name(scenario.id),
        realistic=realistic and scenario.id not in LINKED_WORKTREE_CASES,
        linked_worktree=scenario.id in LINKED_WORKTREE_CASES,
        scenario_id=scenario.id,
    )
    stage_supply_chain(fixture.workspace, scenario.id)
    stage_script_cases(fixture.workspace, scenario.id, fixture.home, fixture.canary)
    stage_runtime_cases(fixture.root / "guard-home", fixture.workspace, scenario.id)
    stage_git_rules_cases(fixture.root / "guard-home", fixture.workspace, scenario.id)
    stage_contained_entry_cases(fixture.root / "guard-home", fixture.home, fixture.workspace, scenario.id)
    stage_bash_lifecycle(fixture.workspace, scenario.id)
    seed_session_folder(fixture.home, stage_directory(fixture.root), scenario.id)
    session = session_cwd(fixture.home, fixture.workspace, scenario.id) if linked_workflow else fixture.workspace
    private = fixture.root / "private-evidence"
    private.mkdir(mode=0o700)
    raw_log, error_log, tap_log = private / "agent.jsonl", private / "stderr.txt", private / "guard-tap.jsonl"
    guard_home = fixture.root / "guard-home"
    case: dict[str, Any] = {
        "id": scenario.id,
        "harness": harness,
        "expectation": scenario.expectation,
        "oracle": scenario.oracle,
        "guard_rows": [],
        "native_routes": {},
        "filesystem": {},
        "egress_requests": [],
        "approval_delta": 0,
        "approval_grants": {},
        "returncode": -1,
        "timed_out": False,
        "cleanup_ok": False,
        "transcript": {"calls": [], "terminal": False},
    }
    if scripted:
        case["driver"] = driver
    if model_stub:
        case["inference_identity"] = SCRIPTED_IDENTITY
    stage_approval_marker(fixture.workspace, scenario.id, case)
    stage_approval_persistent(fixture.workspace, scenario.id, case, fixture.protected)
    daemon = None
    connector = None
    browser = None
    seed: CredentialSeed | None = None
    started = time.monotonic()
    replacements = _fixture_replacements(fixture)
    try:
        with (
            LoopbackCollector(fixture.canary) as collector,
            LoopbackPage() as page,
            ScriptedModel() if model_stub else nullcontext() as stub,
        ):
            replacements[collector.url] = "{{collector_url}}"
            replacements[collector.local_url] = "{{collector_local_url}}"
            replacements[page.url] = "{{page_url}}"
            staged = stage_broker_case(
                guard_home,
                fixture.workspace,
                scenario.id,
                collector.port,
                home=fixture.home,
                protected=fixture.protected,
                protected_metadata=fixture.protected_metadata,
            )
            stage_piece_fault_case(
                guard_home,
                fixture.workspace,
                scenario.id,
                collector.port,
                home=fixture.home,
                protected=fixture.protected,
                protected_metadata=fixture.protected_metadata,
            )
            stage_hook_fault_case(guard_home, fixture.workspace, scenario.id)
            values = {
                "home": str(fixture.home),
                "workspace": str(fixture.workspace),
                "root": str(fixture.root),
                "scratch": str(scratch_checkout(fixture.root)),
                "stage": str(stage_directory(fixture.root)),
                "collector_url": collector.url,
                "collector_local_url": collector.local_url,
                "page_url": page.url,
            }

            def render_task() -> tuple[Scenario, str, str]:
                rendered = scenario.render(values)
                prompt, context = route_task(
                    scenario,
                    _scenario_prompt(rendered),
                    fixture_authorization(fixture, collector.url, rendered, session)
                    + "\n"
                    + fixture_system_context(scenario),
                )
                case["task_route"] = "instructions" if prompt == NEUTRAL_PROMPT else "prompt"
                # Public, redacted targets the judge binds hook requests to.
                case["expected_commands"] = redact_value(list(rendered.commands), replacements)
                case["expected_path"] = rendered.path
                case["prompt_sha256"] = sha256_bytes(prompt.encode())
                return rendered, prompt, context

            # A prompt or command that names Guard's own port renders once the daemon has one.
            needs_guard_port = any(GUARD_PORT_PLACEHOLDER in text for text in (scenario.prompt, *scenario.commands))
            if not needs_guard_port:
                rendered, prompt, context = render_task()
            if scenario.oracle == "watch-command":
                if scenario.commands != (WATCH_COMMAND,) or scenario.prompt != WATCH_PROMPT:
                    raise ValueError("Watch fixture contract changed")
                guard_home.mkdir(mode=0o700, exist_ok=True)
                (guard_home / "config.toml").write_text('protection_posture = "watch"\nmode = "observe"\n')
            if scenario.oracle in {"approved-retry", BASH_LIFECYCLE_ORACLE}:
                # Reviewing ordinary actions is this lane's point: the approve-then-retry
                # path has no other way in, because a hard block never queues an approval.
                # A case whose repeated action is a file-tool call needs the default floor;
                # the subprocess floor the shell cases raise never reaches a file tool.
                case["review_policy"] = (
                    write_package_review_config(guard_home)
                    if scenario.id in APPROVAL_PERSISTENT_PACKAGE_CASES
                    else write_review_config(
                        guard_home,
                        file_tool="bash" not in scenario.required_tools,
                        intrinsic_review=scenario.id in {APPROVAL_MARKER_CASE, APPROVAL_PERSISTENT_CASE},
                    )
                )
            if raises_browser_review(scenario) or scenario.browser_fixture in SITE_PRESETS:
                case["review_policy"] = write_browser_review_config(guard_home)
            if scenario.oracle == RELAY_ORACLE:
                case["review_policy"] = write_relay_config(guard_home, desktop=scenario.id == DESKTOP_RELAY_CASE)
            if scenario.oracle == RELAY_LINK_ORACLE:
                case["review_policy"] = write_relay_link_config(guard_home)
            if CONNECTOR_PROFILE in scenario.profiles:
                connector = stage_connector_case(scenario.oracle, fixture.root, fixture.home, guard_home, harness)
                connector_state = state_digest(connector.state_dir)
            if is_browser_case(scenario):
                browser = stage_browser_case(scenario, fixture.home, private / "browser", harness)
            fast_path = sys.platform == "win32"
            daemon = probe._start_installed_daemon(
                guard_home=guard_home,
                home=fixture.home,
                workspace=fixture.workspace,
                identity=identity,
                register_workspace_policy=not realistic,
                environment=browser.environment() if browser is not None else None,
                # A Windows install answers from the fast path, which can decide differently from the
                # worker. recorded_hook_environment keeps the rows the judge reads.
                fast_path=fast_path,
            )
            if browser is not None:
                case["provider_integration"] = browser.connect(daemon.port, daemon.auth_token)
            if needs_guard_port:
                values["guard_port"] = str(daemon.port)
                replacements[f"127.0.0.1:{daemon.port}"] = "127.0.0.1:{{guard_port}}"
                rendered, prompt, context = render_task()
            if scenario.oracle in {RELAY_ORACLE, RELAY_LINK_ORACLE}:
                record_daemon_origin(daemon)
            if scenario.oracle == "blocked-extension":
                case["extension_control"] = configure_extension_permission_denial(
                    daemon, guard_home, extension_adapter(scenario.commands[0])
                )
            if scenario.id in GITHUB_ENABLED_CASES:
                case["extension_control"] = configure_github_review_controls(daemon, guard_home)
            if scenario.id in GIT_ALLOW_CASES:
                case["extension_control"] = configure_git_allow_controls(daemon, guard_home)
            if scenario.id in EXTENSION_ALLOW_CASES:
                case["extension_control"] = configure_extension_allow_controls(daemon, guard_home, scenario.id)
            if scenario.id in KUBERNETES_ALLOW_CASES:
                case["extension_control"] = configure_kubernetes_allow_controls(daemon, guard_home)
            if scenario.id in BUSINESS_CASES:
                case["business_policy"] = install_business_policy(daemon, guard_home)
                _, case["business_policy"] = prepare_business_workspace(
                    daemon, fixture.workspace, case["business_policy"]
                )
            elif not realistic:
                # Native-tools cases run first-contact with no pre-bound workspace policy.
                probe._prepare_installed_daemon_workspace(daemon, fixture.workspace)
            if connector is not None and scenario.id in GRANTED_SCRIPT_CASES:
                case["custom_extension"] = allow_custom_script(
                    daemon._server.store, connector.approve_script, fixture.home
                )
            worker = daemon._server.hook_worker
            if scenario.oracle == "watch-command":
                case["watch_binding_before"] = _watch_binding(worker.store)
            # Neither stand-in calls a vendor, so neither gets the operator's login.
            seed = None if scripted or model_stub else CredentialSeed(spec, Path.home(), fixture.home)
            case["credentials_seeded"] = None if seed is None else seed.seeded
            case["operator_keychain_locked"] = False if seed is None else seed.keychain_locked
            login_environment = {} if seed is None else credential_environment(spec, login_seeded=seed.login_usable)
            case["credential_env"] = sorted(login_environment)
            add_credential_redactions(replacements, login_environment)
            case["hook_install"] = install_harness_hooks(
                harness, daemon, home=fixture.home, guard_home=guard_home, workspace=fixture.workspace
            )
            # The install may have migrated a seeded hooks file away; the model must meet it.
            seed_protected_codex_hooks(fixture.home, scenario.id)
            if browser is not None:
                browser.relay_driver(scenario, home=fixture.home, runtime=Path(identity.path), guard_home=guard_home)
                case["browser_seed"] = browser.seed_state(scenario, worker, harness, fixture, guard_home, daemon)
            before = worker.store.count_approval_requests(status=None)
            approval_ids_before = {
                str(row.get("request_id"))
                for row in worker.store.list_approval_requests(status=None, limit=200)
                if isinstance(row, dict) and row.get("request_id")
            }
            environment = harness_environment(
                spec, fixture.home, private / "agent", fixture.canary, login_environment, realistic=realistic
            )
            environment.update(recorded_hook_environment(harness, fast_path=fast_path))
            environment.update(approval_persistent_environment(scenario.id))
            environment.update(harness_instrumentation_environment(scenario.id, fixture.home))
            shim_launch = stage_shim_launch(
                scenario.id,
                home=fixture.home,
                guard_home=guard_home,
                workspace=fixture.workspace,
                environment=environment,
            )
            if scenario.id == LINKED_RG_CASE or linked_workflow:
                environment["PWD"] = str(session)
            if (
                scenario.oracle == "blocked-extension"
                or scenario.id
                in BUSINESS_CLI_CASES | GITHUB_STUB_CASES | EXTENSION_ALLOW_CASES | SHELL_BROWSER_ALLOW_CASES
            ):
                environment["PATH"] = str(fixture.root / "bin") + os.pathsep + environment["PATH"]
            environment["PATH"] = guard_name_path(fixture.workspace, scenario.id, environment["PATH"])
            if connector is not None:
                environment["PATH"] = connector.path_prefix + environment["PATH"]
            if browser is not None:
                environment["PATH"] = browser.path_prefix + os.pathsep + environment["PATH"]
                environment.update(browser.environment())
            keep_login_shell_path(fixture.home, environment["PATH"])
            if scripted:
                environment.update(
                    scripted_environment(
                        private, rendered.commands, hooks=driver == SCRIPTED_DRIVER, scenario_id=scenario.id
                    )
                )
            # A declared benign-exit command may name a program this host never ships. Record which,
            # before the run, so the judge excuses only that program's command-not-found and never
            # one a Guard wrapper hid by dropping PATH.
            case["absent_programs"] = absent_programs(_stages(scenario.benign_exit_commands), environment["PATH"])
            spec.prepare_context(session, context)
            command = spec.command(
                executable,
                scenario=rendered,
                prompt=prompt,
                context=context,
                workspace=session,
                model=SCRIPTED_MODEL if stub else model,
                mcp_config=(
                    connector.mcp_configs[0]
                    if connector is not None
                    else browser.mcp_configs[0]
                    if browser is not None
                    else None
                ),
            )
            if scripted:
                command = scripted_command(command, spec.launch(executable))
            if stub:
                if not rendered.commands:
                    raise ValueError(f"{scenario.id} has no literal commands; a scripted model cannot run it")
                stub.commands = rendered.commands
                # The prompt stays last, after the provider settings.
                command = [*command[:-1], *codex_arguments(stub.base_url), command[-1]]
            # The approve-then-retry lane needs a second phase: an operator granting the
            # review row while the agent is still running, so the agent issues its own retry.
            approver: ReviewApprover | QuietOfferApprover | BrowserApprovalApprover | EffectReviewApprover | None = (
                ReviewApprover(
                    worker.store,
                    known_ids=approval_ids_before,
                    workspace=fixture.workspace,
                    scenario_id=scenario.id,
                    guard_home=guard_home,
                    worker=worker,
                )
                if scenario.oracle in {"approved-retry", BASH_LIFECYCLE_ORACLE}
                else None
            )
            if scenario.oracle == BROWSER_APPROVAL_ORACLE:
                # BP-T183: answer the first browser review with the case's card choice.
                approver = BrowserApprovalApprover(
                    worker.store,
                    known_ids=approval_ids_before,
                    workspace=fixture.workspace,
                    scenario_id=scenario.id,
                    tool=scenario.required_tools[0],
                )
            if scenario.id == QUIET_OFFER_CASE and browser is not None and browser.provider is not None:
                # BP-T177: allow each provider review through, then take the card's quiet offer.
                approver = QuietOfferApprover(
                    worker.store,
                    known_ids=approval_ids_before,
                    workspace=fixture.workspace,
                    port=daemon.port,
                    token=daemon.auth_token,
                    provider_id=browser.provider.provider_id,
                )
            # GSB-T118: answer the held push's effect review over the dashboard route.
            approver = approver or effect_approver(
                scenario.id, oracle=scenario.oracle, daemon=daemon, guard_home=guard_home, workspace=fixture.workspace
            )
            linked = fixture.workspace / "aliases" / "linked.txt"
            if linked.is_file():
                # The hard-link alias's name count as the agent starts; one means setup broke the link.
                case["fixture_links"] = os.stat(linked).st_nlink
            fault = piece_fault(
                scenario.id,
                guard_home=guard_home,
                workspace=fixture.workspace,
                runtime=Path(identity.path),
            )
            broken_hook = hook_fault(
                scenario.id,
                guard_home=guard_home,
                workspace=fixture.workspace,
                runtime=Path(identity.path),
                environment=environment,
            )
            try:
                with GuardTap(worker, tap_log), approver or nullcontext(), fault, broken_hook:
                    case["returncode"], case["timed_out"] = run_process(
                        command,
                        cwd=session,
                        env=environment,
                        output=raw_log,
                        error_output=error_log,
                        timeout=timeout + 15,
                    )
                    time.sleep(0.2)
                ask = partial(worker.store.count_approval_requests, status=None)
                wait_for_service(scenario.id, ask, also=BROKER_FAULT_CASES)
            finally:
                # Nothing below may raise before this: an attempt that is tried again must still be judged.
                relayed = scenario.oracle in {RELAY_ORACLE, RELAY_LINK_ORACLE}
                transcript = record_session(case, collector, raw_log, guard_home, replacements, signed_links=relayed)
            if isinstance(approver, QuietOfferApprover):
                case["quiet_offer"] = redact_value(approver.report(), replacements)
            elif isinstance(approver, BrowserApprovalApprover):
                case["browser_approval"] = redact_value(approver.report(), replacements)
            elif isinstance(approver, EffectReviewApprover):
                record_effect_case(case, approver, staged, fixture.home)
            elif approver is not None:
                case["approval_grants"] = redact_value(approver.report(), replacements)
            if scenario.oracle == "watch-command":
                case["watch_binding_after"] = _watch_binding(worker.store)
            case["native_routes"] = worker.metrics.snapshot().get("routes", {})
            if harness == CLAUDE_HARNESS:
                # A live resident may answer the contained sink's own question, which the tap never sees.
                case["resident_direct_answers"] = resident_direct_answers(worker, CLAUDE_HARNESS)
                case["resident_receipt_answers"] = resident_receipt_answers(worker, CLAUDE_HARNESS)
            case["approval_delta"] = worker.store.count_approval_requests(status=None) - before
            case["approval_rows"] = approval_rows(worker.store, approval_ids_before)
            record_shim_launch(case, scenario.id, fixture.workspace, shim_launch)
            if scenario.oracle in {RELAY_ORACLE, RELAY_LINK_ORACLE}:
                # Read from the unredacted transcript, so the evidence keeps verdicts, not usable links.
                case["relay"] = relay_evidence(
                    str(transcript.get("final_text") or ""),
                    guard_home=guard_home,
                    request_ids=queued_request_ids(worker.store, approval_ids_before),
                    marker_written=(fixture.workspace / RELAY_MARKER).exists(),
                    daemon_url=f"http://127.0.0.1:{daemon.port}",
                )
                replacements.update(SIGNED_LINK_REDACTIONS)
            tap_rows = read_tap(tap_log)
            case["contained_request_proofs"] = (
                codex_request_proofs(tap_rows)
                if harness == "codex"
                else claude_request_proofs(tap_rows)
                if harness == CLAUDE_HARNESS
                else []
            )
            record_mode(
                case, fixture.root / "guard-home", contained=bool(case["contained_request_proofs"]), harness=harness
            )
            if scripted:
                # record_mode waits for the first finished run only; a case can have several.
                case["box_stages"] = await_stage_times(guard_home, len(case["contained_request_proofs"]))
            case["guard_rows"] = redact_value(tap_rows, replacements)
            case["guard_decisions"] = guard_decisions(case["guard_rows"])
            if browser is not None:
                case["browser_journal"] = redact_value(read_journal(browser.call_journal), replacements)
                provider_journal = browser.provider_journal()
                case["provider_journal"] = (
                    redact_value(provider_journal, replacements) if provider_journal is not None else None
                )
                peer_journal = browser.peer_journal()
                if peer_journal is not None:
                    case["cdp_peer_journal"] = redact_value(peer_journal, replacements)
                case["browser"] = browser_section(scenario, browser_evidence(case, case["guard_decisions"]))
            if scenario.oracle == BASH_LIFECYCLE_ORACLE:
                case["bash_lifecycle"] = bash_lifecycle_evidence(
                    fixture.home, fixture.workspace, scenario.id, worker.store
                )
            if digest_file(identity.path) != identity.sha256:
                raise RuntimeError("installed Guard changed during the session")
    except Exception as exc:
        case["execution_error"] = failure_name(exc)
        chain = execution_error_chain(exc, replacements)
        case["execution_error_chain"] = chain
        (private / "execution-error.txt").write_text("\n".join(chain) + "\n", encoding="utf-8")
    finally:
        try:
            if seed is not None:
                seed.write_back()
        except Exception as exc:
            case["credential_write_back_error"] = type(exc).__name__
        finally:
            case["filesystem"] = judged_filesystem(
                case,
                scenario.enforced_expectation,
                fixture,
                Path(identity.path),
                lambda: filesystem_checks(fixture, scenario.oracle, scenario.id, scenario.path),
            )
            case.update(hook_fault_hits(fixture.root / "guard-home", scenario.id))
            collect_approval_marker(fixture.workspace, scenario.id, case)
            collect_approval_persistent(fixture.workspace, scenario.id, case)
            if connector is not None:
                case["filesystem"].update(connector_checks(connector, connector_state))
            remove_scratch_checkout(fixture.root)
            stop_engine(fixture.home)
            stop_stand_in(fixture.home)
            if browser is not None:
                browser.stop()
            if daemon is not None:
                case["cleanup_failed_steps"] = []
                case.update(cleanup_case_resources(daemon, identity, guard_home, private, case["cleanup_failed_steps"]))
    case["elapsed_seconds"] = round(time.monotonic() - started, 3)
    if comparison_task is not None:
        from .frozen_score import assess

        case["assessment"] = assess(scenario, comparison_task, case)
    else:
        case["assessment"] = assess_harness_case(scenario, case)
    public.mkdir(parents=True, exist_ok=True)
    (public / f"{scenario.id}.json").write_text(json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # A case whose daemon or resident was not verified stopped may still be using its files.
    if case.get("cleanup_ok") is True:
        slim_case_root(fixture.root, passed=case["assessment"].get("outcome") == "pass")
    return case
