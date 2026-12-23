"""Structured remote administration command extension tests."""

from __future__ import annotations

from pathlib import Path

from codex_plugin_scanner.guard.runtime.command_extensions import (
    BUILT_IN_COMMAND_EXTENSION_REGISTRY,
)
from codex_plugin_scanner.guard.runtime.extension_control_contract import (
    CONTROL_SCHEMA_VERSION,
    ControlLayerKind,
    ControlState,
    ControlTarget,
    ControlTargetKind,
    ExtensionControl,
    ExtensionControlLayer,
)
from tests.command_extension_contracts import (
    assert_review_required_cases,
    assert_reviewed_command_cases,
    assert_safe_command_cases,
)
from tests.native_command_test_support import inspect_command_native_test as inspect_command
from tests.native_command_test_support import real_native_command_evaluation

REMOTE_REVIEW_CASES: tuple[tuple[str, str, str], ...] = (
    ("ssh host.example uptime", "SSH remote execution command", "command.remote.ssh.execution"),
    (
        "ssh -p 2222 host.example sudo systemctl restart api",
        "SSH remote execution command",
        "command.remote.ssh.execution",
    ),
    (
        "ssh.exe -oStrictHostKeyChecking=no host.example -- uname -a",
        "SSH remote execution command",
        "command.remote.ssh.execution",
    ),
    ("ssh -g host.example uptime", "SSH remote execution command", "command.remote.ssh.execution"),
    (
        "ssh -o 'RemoteCommand=uname -a' host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "ssh -oProxyCommand='sh -c id' host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "ssh -oKnownHostsCommand='sh -c id' host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "ssh -voProxyCommand='sh -c id' host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "ssh -4oRemoteCommand='id' host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "ssh -oLocalCommand='sh -c id' -oPermitLocalCommand=yes host.example",
        "SSH configured execution command",
        "command.remote.ssh.configured-execution",
    ),
    (
        "echo 'sudo reboot' | ssh host.example",
        "SSH remote execution command",
        "command.remote.ssh.stdin-execution",
    ),
    (
        "cat deploy.sh | ssh -T host.example",
        "SSH remote execution command",
        "command.remote.ssh.stdin-execution",
    ),
    (
        "sort commands.txt | ssh host.example",
        "SSH remote execution command",
        "command.remote.ssh.stdin-execution",
    ),
    (
        "mosh host.example -- docker ps",
        "SSH remote execution command",
        "command.remote.ssh.mosh-execution",
    ),
    (
        "ssh -I ./libexample-pkcs11.so host.example",
        "SSH configured execution command",
        "command.remote.ssh.provider-library",
    ),
    (
        "ssh -oPKCS11Provider=./libexample.so host.example",
        "SSH configured execution command",
        "command.remote.ssh.provider-library",
    ),
    (
        "ssh -N -L 8080:localhost:80 host.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -fNL5432:localhost:5432 host.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -N -R 9000:localhost:3000 host.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -D 1080 -N host.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -o RemoteForward='9000 localhost:3000' host.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -W db.example.invalid:5432 bastion.example",
        "SSH port forwarding command",
        "command.remote.ssh.port-forwarding",
    ),
    (
        "ssh -A host.example",
        "SSH credential forwarding command",
        "command.remote.ssh.credential-forwarding",
    ),
    (
        "ssh -X host.example",
        "SSH credential forwarding command",
        "command.remote.ssh.credential-forwarding",
    ),
    (
        "ssh -o ForwardAgent=yes host.example",
        "SSH credential forwarding command",
        "command.remote.ssh.credential-forwarding",
    ),
    (
        "ssh -o StrictHostKeyChecking=no host.example",
        "SSH host key verification bypass",
        "command.remote.ssh.host-key-bypass",
    ),
    (
        "ssh -vo StrictHostKeyChecking=no host.example",
        "SSH host key verification bypass",
        "command.remote.ssh.host-key-bypass",
    ),
    (
        "ssh -voStrictHostKeyChecking=no host.example",
        "SSH host key verification bypass",
        "command.remote.ssh.host-key-bypass",
    ),
    (
        "ssh -o UserKnownHostsFile=/dev/null host.example",
        "SSH host key verification bypass",
        "command.remote.ssh.host-key-bypass",
    ),
    (
        "sshpass -p example-password sftp deploy@host.example",
        "SSH password automation command",
        "command.remote.ssh.password-automation",
    ),
    (
        "sshpass -e sftp deploy@host.example",
        "SSH password automation command",
        "command.remote.ssh.password-automation",
    ),
    (
        "ssh-copy-id -i ~/.ssh/id_example.pub deploy@host.example",
        "SSH authorized key installation",
        "command.remote.ssh.authorized-key-install",
    ),
    (
        "ssh-keygen -R host.example",
        "SSH known host key removal",
        "command.remote.ssh.known-host-removal",
    ),
    (
        "ssh-keygen -Rhost.example",
        "SSH known host key removal",
        "command.remote.ssh.known-host-removal",
    ),
    (
        "ssh-add -D",
        "SSH agent identity removal",
        "command.remote.ssh.agent-identity-removal",
    ),
    (
        "ssh-add -d ~/.ssh/id_example",
        "SSH agent identity removal",
        "command.remote.ssh.agent-identity-removal",
    ),
    (
        "autossh -M 0 -f -N -L 5432:localhost:5432 host.example",
        "Persistent SSH session command",
        "command.remote.ssh.persistent-session",
    ),
    ("scp artifact.zip host.example:/srv/app/", "SCP overwrite command", "command.remote.scp.transfer"),
    ("scp -p artifact.zip host.example:/srv/app/", "SCP overwrite command", "command.remote.scp.transfer"),
    (
        "scp.cmd -P2222 host.example:/srv/app/config ./config",
        "SCP overwrite command",
        "command.remote.scp.transfer",
    ),
    (
        "rsync -av --delete ./out/ host.example:/srv/app/",
        "Rsync destructive command",
        "command.remote.rsync.deletion",
    ),
    (
        "rsync.exe --remove-source-files ./queue/ host.example:/archive/",
        "Rsync destructive command",
        "command.remote.rsync.deletion",
    ),
    (
        "rsync --rsync-path='sh -c id' ./out/ host.example:/srv/app/",
        "Rsync remote shell command",
        "command.remote.rsync.remote-shell",
    ),
    (
        "rsync -e 'sh -c id' ./out/ host.example:/srv/app/",
        "Rsync remote shell command",
        "command.remote.rsync.remote-shell",
    ),
    (
        "RSYNC_RSH='sh -c id' rsync ./out/ host.example:/srv/app/",
        "Rsync remote shell command",
        "command.remote.rsync.remote-shell",
    ),
    (
        "env RSYNC_RSH='sh -c id' rsync ./out/ host.example:/srv/app/",
        "Rsync remote shell command",
        "command.remote.rsync.remote-shell",
    ),
    (
        "essh run web -- sudo systemctl restart api",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    (
        "essh --theme dark run web -- uptime",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    (
        "essh --theme=dark run web -- uptime",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    (
        "essh.exe run web -- uname -a",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    ("essh hosts remove web-1", "essh cache removal command", "command.remote.essh.cache-removal"),
    ("essh keys remove deploy-key", "essh cache removal command", "command.remote.essh.cache-removal"),
    (
        "essh workspace remove production",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh.cmd --theme nord keys remove deploy-key",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh hosts --theme dark remove web-1",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh keys --theme=dark remove deploy-key",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh workspace --theme=nord remove production",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh hosts remove --theme dark web-1",
        "essh cache removal command",
        "command.remote.essh.cache-removal",
    ),
    (
        "essh run --theme dark web -- uptime",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    (
        "essh run web -- --help",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
    (
        "essh run web -- essh --help",
        "essh group execution command",
        "command.remote.essh.group-execution",
    ),
)


def test_remote_rules_feed_runtime_hooks(tmp_path: Path) -> None:
    native_floor_cases = {case[0] for case in REMOTE_REVIEW_CASES if "RSYNC_RSH=" in case[0]}
    assert_reviewed_command_cases(
        tuple(
            case
            for case in REMOTE_REVIEW_CASES
            if not case[2].startswith("command.remote.essh.") and case[0] not in native_floor_cases
        ),
        tmp_path,
    )
    for command in native_floor_cases:
        # RSYNC_RSH steers the remote shell exactly like `rsync -e`, so it never
        # runs silently: it stops at the remote-shell rule's review or stricter.
        action = real_native_command_evaluation(command, cwd=tmp_path).evaluation.minimum_action
        assert action in {"review", "block"}, command


def _essh_control_layer(state: ControlState) -> ExtensionControlLayer:
    return ExtensionControlLayer(
        schema_version=CONTROL_SCHEMA_VERSION,
        kind=ControlLayerKind.LOCAL_ADMIN,
        catalog_digest=BUILT_IN_COMMAND_EXTENSION_REGISTRY.catalog_digest,
        global_lockdown=False,
        controls=(
            ExtensionControl(
                target=ControlTarget(ControlTargetKind.EXTENSION, "command.remote.essh"),
                state=state,
            ),
        ),
    )


def test_essh_rules_are_inert_until_local_admin_enable(tmp_path: Path) -> None:
    essh_cases = tuple(case for case in REMOTE_REVIEW_CASES if case[2].startswith("command.remote.essh."))
    for command, action_class, rule_id in essh_cases:
        inert = real_native_command_evaluation(
            command,
            cwd=tmp_path,
            home_dir=tmp_path,
            compatibility_action_class=action_class,
            extension_control_layers=(),
        ).evaluation
        assert all(item.extension.extension_id != "command.remote.essh" for item in inert.extension_observations)
        assert all(item.extension.extension_id != "command.remote.essh" for item in inert.matches)
        assert inert.controlling_action_class is None
        assert inert.controlling_rule_id is None

        enabled = real_native_command_evaluation(
            command,
            cwd=tmp_path,
            home_dir=tmp_path,
            compatibility_action_class=action_class,
            extension_control_layers=(_essh_control_layer(ControlState.ENABLED),),
        ).evaluation
        assert any(item.extension.extension_id == "command.remote.essh" for item in enabled.extension_observations)
        assert any(item.extension.extension_id == "command.remote.essh" for item in enabled.matches)
        assert enabled.controlling_action_class == action_class
        assert enabled.controlling_rule_id == rule_id

        disabled = real_native_command_evaluation(
            command,
            cwd=tmp_path,
            home_dir=tmp_path,
            compatibility_action_class=action_class,
            extension_control_layers=(_essh_control_layer(ControlState.DISABLED),),
        ).evaluation
        assert all(item.extension.extension_id != "command.remote.essh" for item in disabled.extension_observations)
        assert all(item.extension.extension_id != "command.remote.essh" for item in disabled.matches)
        assert disabled.controlling_action_class is None
        assert disabled.controlling_rule_id is None


# A login that names only a destination opens a shell that can run anything. The
# hook always stopped these for review; the login rule now names them, and none of
# the option rules that these spellings switch off matches.
REMOTE_LOGIN_COMMANDS: tuple[str, ...] = (
    "echo uptime | ssh -n host.example",
    "ssh host.example",
    "ssh -voProxyCommand=none host.example",
    "ssh -oProxyCommand=none host.example",
    "ssh -o StrictHostKeyChecking=accept-new -T git@host.example",
    "ssh -o StrictHostKeyChecking=yes host.example",
    "ssh -o ForwardAgent=no host.example",
    "ssh -o ForwardX11=no -o ForwardX11Trusted=yes host.example",
    "ssh -a -x -T host.example",
    "ssh -J jump.example host.example",
    "mosh host.example",
)


def test_plain_remote_logins_match_only_the_login_rule(tmp_path: Path) -> None:
    login = "command.remote.ssh.interactive-login"
    assert_reviewed_command_cases(
        tuple((command, "SSH remote execution command", login) for command in REMOTE_LOGIN_COMMANDS),
        tmp_path,
    )
    for command in REMOTE_LOGIN_COMMANDS:
        evaluation = real_native_command_evaluation(command, cwd=tmp_path).evaluation
        assert {owned.match.rule.rule_id for owned in evaluation.matches} == {login}, command


# Commands that only report on the client. No rule named them, so they were sent to a
# sandbox without a network or an agent, or held for review.
CLIENT_STATUS_COMMANDS: tuple[str, ...] = (
    "ssh -G host.example uptime",
    "ssh -vG host.example uptime",
    "ssh -Q cipher host.example uptime",
    "ssh -O check host.example uptime",
    "ssh -O check host.example",
    "ssh-keygen -F host.example",
    "ssh-keygen -lf ./key.pub",
    "ssh-keyscan -T 5 host.example",
    "ssh-add -l",
    "ssh-add -L",
)


def test_client_status_commands_name_the_status_rule(tmp_path: Path) -> None:
    status = "command.remote.ssh.client-status"
    assert_reviewed_command_cases(
        tuple((command, "SSH client status command", status) for command in CLIENT_STATUS_COMMANDS),
        tmp_path,
    )
    for command in CLIENT_STATUS_COMMANDS:
        evaluation = real_native_command_evaluation(command, cwd=tmp_path).evaluation
        assert {owned.match.rule.rule_id for owned in evaluation.matches} == {status}, command


KEY_AND_TOOL_COMMANDS: tuple[tuple[str, str, str], ...] = (
    ("ssh-keygen -t ed25519 -f key.pem -N ''", "SSH key generation", "key-generation"),
    ("ssh-keygen -p -f key.pem", "SSH key file change", "key-file-change"),
    ("ssh-keygen -y -f key.pem", "SSH key conversion", "key-conversion"),
    ("ssh-keygen -s ca.pem -I example -n deploy key.pub", "SSH key signing", "key-signing"),
    ("ssh-add -t 3600 key.pem", "SSH agent identity loading", "agent-identity-load"),
    ("ssh-agent -s", "SSH agent session command", "agent-session"),
    ("sshfs web-1:/srv ./mnt", "SSH remote mount command", "remote-mount"),
    ("sshfs web-1:/srv ./mnt -o reconnect", "SSH configured execution command", "configured-mount"),
    ("pdsh -w web-1 uptime", "Fan-out remote execution command", "fan-out-execution"),
)


def test_key_agent_and_tool_commands_name_their_own_rule(tmp_path: Path) -> None:
    cases = tuple((command, action, f"command.remote.ssh.{rule}") for command, action, rule in KEY_AND_TOOL_COMMANDS)
    assert_reviewed_command_cases(cases, tmp_path)
    for command, _action, rule in cases:
        evaluation = real_native_command_evaluation(command, cwd=tmp_path).evaluation
        assert {owned.match.rule.rule_id for owned in evaluation.matches} == {rule}, command


REMOTE_SAFE_COMMANDS: tuple[str, ...] = (
    "ssh -vGoProxyCommand='sh -c id' host.example",
    "ssh -V",
    "ssh -V host.example uptime",
    "ssh -N host.example uptime",
    "ssh -G -oProxyCommand='sh -c id' host.example",
    "ssh -oLocalCommand='sh -c id' host.example",
    "ssh -oPermitLocalCommand=no -oLocalCommand='sh -c id' host.example",
    "ssh-copy-id -n deploy@host.example",
    "sshpass -V",
    "scp -h",
    "scp -vo StrictHostKeyChecking=no source",
    "rsync -av ./out/ host.example:/srv/app/",
    "rsync -av --delete ./out/ host.example:/srv/app/ --dry-run",
    "rsync -avn --delete ./out/ host.example:/srv/app/",
    "rsync -av --delete ./out/ host.example:/srv/app/ --no-dry-run --dry-run",
    "rsync -av --delete ./out/ host.example:/srv/app/ --no-dry-run -n",
    "grep 'ssh host command|scp source target|rsync --delete' docs",
    "echo ssh host.example uptime",
    "essh connect web-1",
    "essh connect remove",
    "essh hosts list",
    "essh hosts add web-1",
    "essh keys list",
    "essh workspace list",
    "essh workspace show production",
    "essh workspace save production web-1 web-2",
    "essh why web-1",
    "essh session list",
    "essh audit",
    "grep 'essh run web -- uptime' docs",
    "echo essh keys remove deploy-key",
    "essh hosts --theme dark list",
    "essh hosts --theme dark add web-1",
    "essh workspace --theme dark show production",
    "grep 'essh hosts --theme dark remove web-1' docs",
    "essh -h",
    "essh --help",
    "essh -V",
    "essh --version",
    "essh --help run",
    "essh --help keys remove deploy-key",
    "essh run --help",
    "essh hosts remove --help",
    "essh hosts --help remove web-1",
    "essh keys --help remove deploy-key",
    "essh --theme dark run --help",
    "essh -V run web -- uptime",
)


def test_remote_observer_and_preview_commands_remain_safe(tmp_path: Path) -> None:
    upload_cases = tuple(command for command in REMOTE_SAFE_COMMANDS if command.startswith(("scp ", "rsync ")))
    assert_safe_command_cases(
        tuple(command for command in REMOTE_SAFE_COMMANDS if command not in upload_cases), tmp_path
    )
    for command in upload_cases:
        assert real_native_command_evaluation(command, cwd=tmp_path).evaluation.minimum_action in {"review", "block"}


def test_rsync_disabled_preview_aliases_remain_live_execution(tmp_path: Path) -> None:
    assert_review_required_cases(
        (
            "rsync -av --delete ./out/ host.example:/srv/app/ --dry-run --no-dry-run",
            "rsync -avn --delete ./out/ host.example:/srv/app/ --no-dry-run",
        ),
        tmp_path,
    )


def test_remote_extensions_publish_official_references() -> None:
    for extension_id in (
        "command.remote.ssh",
        "command.remote.scp",
        "command.remote.rsync",
        "command.remote.essh",
    ):
        extension = BUILT_IN_COMMAND_EXTENSION_REGISTRY.get(extension_id)

        assert extension is not None
        assert extension.reference_urls
        assert all(url.startswith("https://") for url in extension.reference_urls)


def test_rsync_option_values_cannot_forge_dry_run(tmp_path: Path) -> None:
    for command in (
        "rsync --delete --exclude -n src/ dst/",
        "rsync --delete --exclude=-n src/ dst/",
        "rsync --delete -f -n src/ dst/",
        "rsync --delete --log-format -n src/ dst/",
    ):
        payload = inspect_command(command, cwd=tmp_path, home_dir=tmp_path)

        assert payload["status"] == "review", command
        assert payload["controlling_rule_id"] == "command.remote.rsync.deletion", command
