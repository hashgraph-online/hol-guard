"""Contracts for Dispat stable publication and optional main alphas."""

from __future__ import annotations

from pathlib import Path

from scripts.ci import dispat_proposal
from tests.release_workflow_helpers import load_workflow

ROOT = Path(__file__).resolve().parents[1]
DISPAT_WORKFLOW = ROOT / ".github" / "workflows" / "dispat.yml"
PUBLISH_WORKFLOW = ROOT / ".github" / "workflows" / "publish.yml"
PINNED_DISPAT_ACTION = "yohimik/dispat@3213501fe5a86f4e82661a5adada265d59ad2e7e"


def test_dispat_runs_on_main_pushes_and_maintainer_alpha_requests() -> None:
    workflow = load_workflow(DISPAT_WORKFLOW)

    assert workflow["name"] == "Dispat"
    assert workflow["permissions"] == {}
    assert workflow[True]["push"] == {"branches": ["main"]}
    assert workflow[True]["workflow_dispatch"]["inputs"] == {
        "alpha_version": {
            "description": 'Optional test alpha cut from main; "next" picks the next X.Y+1.0aN',
            "type": "string",
            "default": "next",
        }
    }
    assert workflow["concurrency"] == {
        "group": "hol-guard-dispat-${{ github.event_name }}-${{ github.ref }}",
        "cancel-in-progress": False,
        "queue": "max",
    }


def test_dispat_job_is_pinned_and_least_privilege() -> None:
    jobs = load_workflow(DISPAT_WORKFLOW)["jobs"]
    release = jobs["dispat"]
    dispatch = jobs["dispatch-stable-publish"]

    assert release["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert release["if"] == "github.repository == 'hashgraph-online/hol-guard' && github.event_name == 'push'"
    assert release["outputs"]["release_created"] == "${{ steps.release.outputs.release_created }}"
    assert release["outputs"]["tag_name"] == "${{ steps.release.outputs.tag_name }}"
    assert release["outputs"]["sha"] == "${{ steps.release.outputs.sha }}"
    assert release["outputs"]["version"] == "${{ steps.release.outputs.version }}"
    mint_token = next(s for s in release["steps"] if s.get("id") == "release-token")
    assert mint_token["with"]["client-id"] == "${{ vars.HOL_RELEASE_APP_CLIENT_ID }}"
    assert mint_token["with"]["private-key"] == "${{ secrets.HOL_RELEASE_APP_PRIVATE_KEY }}"
    assert mint_token["with"]["permission-contents"] == "write"
    assert mint_token["with"]["permission-pull-requests"] == "write"
    require_token = next(s for s in release["steps"] if s.get("name") == "Require a token that can open pull requests")
    assert "The release GitHub App token is not available." in require_token["run"]
    assert require_token["env"]["APP_TOKEN_SOURCE"] == "${{ steps.release-token.outputs.source }}"
    step = next(s for s in release["steps"] if s.get("id") == "release")
    by_id = {s["id"]: s for s in release["steps"] if "id" in s}
    assert release["steps"][0]["with"]["fetch-depth"] == 0
    assert release["steps"][0]["with"]["persist-credentials"] is False
    for job in (release, load_workflow(PUBLISH_WORKFLOW)["jobs"]["build"]):
        setup = next(s for s in job["steps"] if s.get("uses") == PINNED_DISPAT_ACTION)
        assert setup["with"]["version"] == "1.11.0-rc.19"
    review = by_id["review"]["run"]
    assert ".merge_commit_sha == $sha" in review and ".head.repo.full_name == $repo" in review
    assert '.head.ref == "dispat--main"' in review and '.base.ref == "main"' in review
    assert "--verify-merge" in by_id["plan"]["run"]
    proposal = next(s for s in release["steps"] if s.get("run") == "python -m scripts.ci.dispat_proposal")
    assert proposal["env"]["GH_TOKEN"] == "${{ steps.release-token.outputs.token }}"
    assert dispat_proposal.BRANCH == "dispat--main"
    assert set(dispat_proposal.FILES) == {
        "CHANGELOG.md",
        "pyproject.toml",
        "src/codex_plugin_scanner/version.py",
        "uv.lock",
    }
    assert step["if"] == "steps.review.outputs.merged == 'true'"
    assert step["env"]["VERSION"] == "${{ steps.plan.outputs.version }}"
    assert "gh api --method POST" in step["run"] and "PATCH" not in step["run"]
    assert '== "$GITHUB_SHA"' in step["run"]

    assert dispatch["needs"] == "dispat"
    assert dispatch["permissions"] == {"actions": "write", "contents": "read"}
    assert dispatch["if"] == "needs.dispat.outputs.release_created == 'true'"
    assert "github.run_attempt == 1" not in str(dispatch.get("if", ""))
    run = dispatch["steps"][0]["run"]
    assert 'gh workflow run "Publish to PyPI"' in run
    assert '--ref "$TAG_NAME"' in run
    assert "--ref main" not in run
    assert "-f release_channel=stable" in run
    assert "-f release_train=main" in run
    assert '-f release_version="$VERSION"' in run
    assert '-f expected_sha="$SHA"' in run
    assert "github.token" in dispatch["steps"][0]["env"]["GH_TOKEN"]


def test_stable_dispatch_allows_actions_bot_while_train_alpha_stays_maintainer_only() -> None:
    publish = load_workflow(PUBLISH_WORKFLOW)
    authorize = publish["jobs"]["authorize-release"]["steps"][0]["run"]
    compute = next(
        step["run"] for step in publish["jobs"]["build"]["steps"] if step.get("name") == "Compute publish version"
    )
    alpha_gate = authorize[
        authorize.index("alpha:3.0:refs/heads/release/3.0") : authorize.index("alpha:main:refs/heads/main")
    ]
    stable_gate = authorize[authorize.index("stable:main:refs/heads/main") :]

    assert '"$GITHUB_ACTOR_ID" != "6068672"' in alpha_gate
    assert '"$GITHUB_ACTOR_ID" != "301892678"' in alpha_gate
    assert "41898282" not in alpha_gate
    assert '"$GITHUB_ACTOR_ID" != "41898282"' in stable_gate
    assert '"$GITHUB_ACTOR_ID" != "41898282"' in compute
    assert "refs/tags/v${RELEASE_VERSION}" in authorize
    train_alpha_compute = compute[
        compute.index('"$CHANNEL" == "alpha" && "$TRAIN" == "3.0"') : compute.index(
            '"$CHANNEL" == "alpha" && "$TRAIN" == "main"'
        )
    ]
    assert "41898282" not in train_alpha_compute
    assert compute.index('"$CHANNEL" == "alpha" && "$TRAIN" == "main"') < compute.index("41898282")
    assert compute.index("VALIDATOR_ARGS=(") < compute.index("41898282")
    assert '--arg candidate "$RELEASE_VERSION"' in compute
    assert "$tags | map(select(. != $candidate))" in compute
    assert "Stable tag does not target the dispatch source" in compute


def test_existing_notes_only_github_release_receives_stable_assets() -> None:
    stable_run = next(
        step["run"]
        for step in load_workflow(PUBLISH_WORKFLOW)["jobs"]["release-main"]["steps"]
        if step.get("name") == "Create discoverable main release"
    )

    assert 'gh release view "$tag" --json isDraft,isPrerelease,assets' in stable_run
    assert 'gh release upload "$tag" "${missing_files[@]}"' in stable_run
    assert 'missing_files+=("$local_file")' in stable_run
    assert stable_run.count("existing_dir=$(mktemp -d)") >= 2
    assert 'gh release create "$tag"' in stable_run


def test_stable_jobs_accept_the_dispat_tag_ref() -> None:
    jobs = load_workflow(PUBLISH_WORKFLOW)["jobs"]
    tag_ref = "github.ref == format('refs/tags/v{0}', github.event.inputs.release_version)"
    for job_name in (
        "build-native-guard-wheel-linux-x64",
        "build-native-guard-wheel-macos-x64",
        "build-native-guard-wheel-macos-arm64",
        "build-native-guard-wheel-windows-x64",
        "build-native-guard-wheel-windows-arm64",
        "publish-main-testpypi",
        "reserve-main-tag",
        "publish-main-pypi",
        "release-main",
        "publish-container",
    ):
        condition = jobs[job_name]["if"]
        assert "github.ref == 'refs/heads/main'" in condition
        assert tag_ref in condition
        assert f"(github.ref == 'refs/heads/main' || {tag_ref})" in condition
    reserve_run = next(
        step["run"]
        for step in jobs["reserve-main-tag"]["steps"]
        if step.get("name") == "Bind stable tag to the exact main source"
    )
    testpypi_run = next(
        step["run"]
        for step in jobs["publish-main-testpypi"]["steps"]
        if step.get("name") == "Revalidate main source before TestPyPI"
    )
    assert "git merge-base --is-ancestor" in reserve_run
    assert "git merge-base --is-ancestor" in testpypi_run
    assert "Stable tag source is not an ancestor of main" in reserve_run


def test_alpha_dispatch_is_maintainer_only_and_targets_main() -> None:
    dispatch = load_workflow(DISPAT_WORKFLOW)["jobs"]["dispatch-alpha-publish"]
    step = next(s for s in dispatch["steps"] if s.get("name") == "Dispatch an alpha of the current main commit")
    run = step["run"]

    assert dispatch["if"] == (
        "github.repository == 'hashgraph-online/hol-guard' && "
        "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'"
    )
    assert "needs" not in dispatch
    assert dispatch["permissions"] == {"actions": "write", "contents": "read"}
    assert step["env"]["ACTOR_ID"] == "${{ github.actor_id }}"
    assert "SHA" not in step["env"]
    assert 'SHA=$(gh api "repos/${GITHUB_REPOSITORY}/commits/heads/main" --jq .sha)' in run
    assert run.index("commits/heads/main") < run.index("gh workflow run")
    assert '"$ACTOR_ID" != "6068672" && "$ACTOR_ID" != "301892678"' in run
    assert "41898282" not in run
    assert run.index('"$ACTOR_ID" != "6068672"') < run.index("gh workflow run")
    assert '"$ALPHA_VERSION" =~ ^[0-9]+\\.[0-9]+\\.0a[1-9][0-9]*$' in run
    assert 'gh workflow run "Publish to PyPI"' in run
    assert "--ref main" in run
    assert "-f release_channel=alpha" in run
    assert "-f release_train=main" in run
    assert '-f release_version="$ALPHA_VERSION"' in run
    assert '-f expected_sha="$SHA"' in run


def test_main_alpha_publication_trusts_the_dispat_bot_and_main_ancestry() -> None:
    jobs = load_workflow(PUBLISH_WORKFLOW)["jobs"]
    authorize = jobs["authorize-release"]["steps"][0]["run"]
    main_alpha_gate = authorize[
        authorize.index("alpha:main:refs/heads/main") : authorize.index("stable:main:refs/heads/main")
    ]
    compute = next(step["run"] for step in jobs["build"]["steps"] if step.get("name") == "Compute publish version")
    main_alpha_compute = compute[
        compute.index('"$CHANNEL" == "alpha" && "$TRAIN" == "main"') : compute.index(
            '"$CHANNEL" == "stable" && "$TRAIN" == "main"'
        )
    ]

    assert '"$GITHUB_ACTOR_ID" != "41898282"' in main_alpha_gate
    assert '"$GITHUB_REF" != "refs/heads/main"' in main_alpha_compute
    assert '--base-version "$BASE_VERSION"' in main_alpha_compute
    assert '"$RELEASE_VERSION" == "next"' in main_alpha_compute
    assert "compute_alpha_release_version.py" in main_alpha_compute
    assert "--release-train main" in main_alpha_compute
    assert "already published or reserved" in main_alpha_compute
    assert jobs["build"]["outputs"]["base_version"] == "${{ steps.version.outputs.base_version }}"
    for job_name, step_name in (
        ("publish-alpha-testpypi", "Revalidate alpha source before TestPyPI"),
        ("publish-alpha-pypi", "Revalidate alpha publication authorization"),
    ):
        step = next(s for s in jobs[job_name]["steps"] if s.get("name") == step_name)
        assert 'if [[ "$TRAIN" == "main" ]]; then' in step["run"]
        assert "bash scripts/ci/require_alpha_source_on_main.sh" in step["run"]
        assert "no longer the release train head" in step["run"]
        assert step["env"]["GH_TOKEN"] == "${{ steps.release-token.outputs.token }}"
    script = (ROOT / "scripts" / "ci" / "require_alpha_source_on_main.sh").read_text(encoding="utf-8")
    assert "compare/${SOURCE_SHA}...main" in script
    assert "ahead | identical) ;;" in script


def test_main_alpha_wakes_the_desktop_core_alpha_feed() -> None:
    wake = load_workflow(PUBLISH_WORKFLOW)["jobs"]["wake-alpha-core-feed"]
    step = next(s for s in wake["steps"] if s.get("name") == "Dispatch the exact published alpha Core version")
    run = step["run"]

    assert wake["needs"] == ["build", "release-alpha"]
    assert "needs.release-alpha.result == 'success'" in wake["if"]
    assert "needs.build.outputs.release_train == 'main'" in wake["if"]
    assert wake["permissions"] == {"actions": "write", "contents": "read"}
    assert step["env"]["PUBLICATION_SOURCE_SHA"] == "${{ needs.build.outputs.source_sha }}"
    assert "gh workflow run desktop-core-alpha-feed.yml" in run
    assert "-f release_channel=alpha" in run
    assert "--ref main" in run


def test_alpha_deletion_is_maintainer_only_and_limited_to_prereleases() -> None:
    workflow = load_workflow(ROOT / ".github" / "workflows" / "delete-alpha-release.yml")
    job = workflow["jobs"]["delete"]
    steps = {step["name"]: step["run"] for step in job["steps"] if "run" in step}

    assert set(workflow[True]) == {"workflow_dispatch"}
    assert workflow["permissions"] == {}
    assert job["permissions"] == {"contents": "write", "packages": "write"}
    gate = steps["Require an authorized maintainer and a main alpha version"]
    assert '"$ACTOR_ID" != "6068672" && "$ACTOR_ID" != "301892678"' in gate
    assert '"$VERSION" =~ ^[0-9]+\\.[0-9]+\\.0a[1-9][0-9]*$' in gate
    names = [step["name"] for step in job["steps"]]
    verify = steps["Confirm the tag is a prerelease cut from main"]
    image = steps["Delete the alpha container image tag"]
    release = steps["Delete the GitHub prerelease and tag"]
    assert names.index("Confirm the tag is a prerelease cut from main") < names.index(
        "Delete the alpha container image tag"
    )
    assert names.index("Delete the alpha container image tag") < names.index("Delete the GitHub prerelease and tag")
    assert 'compare/${source_sha}...main" --jq .status' in verify
    assert '"$status" != "ahead" && "$status" != "identical"' in verify
    assert "it is not a prerelease" in verify
    assert "|| true" not in image
    assert 'grep -q "HTTP 404" lookup_error' in image
    assert 'tag="alpha/v${VERSION}"' in release
    assert "--cleanup-tag --yes" in release
    assert "gone" not in steps["Explain the PyPI follow-up"]


def test_alpha_deletion_falls_the_core_feed_back_to_the_last_good_alpha() -> None:
    workflow = load_workflow(ROOT / ".github" / "workflows" / "delete-alpha-release.yml")
    job = workflow["jobs"]["restore-alpha-feed"]
    steps = {step["name"]: step for step in job["steps"]}
    names = [step["name"] for step in job["steps"]]

    assert job["needs"] == "delete"
    assert job["permissions"] == {"actions": "write", "contents": "read"}
    assert job["timeout-minutes"] >= 70
    assert names.index("Route gh through the rate-limit retry wrapper") < names.index("Find the newest live main alpha")
    find = steps["Find the newest live main alpha"]["run"]
    assert 'grep -vxF "$VERSION"' in find
    assert "sort -rV" in find
    assert '"$status" == "ahead" || "$status" == "identical"' in find
    assert '"$release" == "true false"' in find
    dispatch = steps["Dispatch missing Desktop Core sidecars for the fallback alpha"]
    assert dispatch["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert "event=workflow_dispatch&branch=main&head_sha=${SOURCE_SHA}" in dispatch["run"]
    assert "status=success" not in dispatch["run"]
    assert '.name == "Publish alpha to PyPI" and .conclusion == "success"' in dispatch["run"]
    assert "desktop_core_alpha_feed.py inspect-assets" in dispatch["run"]
    assert "partial Core asset set" in dispatch["run"]
    checkout = job["steps"][0]["with"]["sparse-checkout"]
    assert "scripts/release/desktop_core_alpha_feed.py" in checkout
    assert "desktop-core-alpha-feed.yml" in dispatch["run"]
    assert "desktop-core-linux-feed.yml" in dispatch["run"]
    assert "-f release_channel=alpha" in dispatch["run"]
    assert "--ref main" in dispatch["run"]
    assert steps["Report the PyPI yank state"]["if"] == "${{ !cancelled() }}"
    report = steps["Report the PyPI yank state"]["run"]
    assert '[[ -z "$FALLBACK" ]]' in report
    assert "all(.urls[]; .yanked)" in report
    assert "::warning title=Yank ${VERSION} on PyPI::" in report


def test_release_branch_is_fast_forward_only_and_manual_heads_are_preserved(monkeypatch, tmp_path):
    base, old, new = "a" * 40, "b" * 40, "c" * 40
    ref = f"refs/heads/{dispat_proposal.BRANCH}"
    author = {"type": "Bot"}
    writes = []

    def api(endpoint, *, method="GET", **data):
        if method != "GET":
            writes.append((endpoint, method, data))
            return {"sha": new, "verification": {"verified": True}}
        if endpoint.startswith("pulls?"):
            return [{"number": 7, "head": {"sha": old}}]
        if endpoint.startswith("git/matching-refs/"):
            return [{"ref": ref, "object": {"sha": old}}]
        if endpoint == "commits/main":
            return {"sha": base}
        if endpoint.startswith("compare/"):
            return {"status": "diverged"}
        assert endpoint == f"commits/{old}"
        return {
            "author": author,
            "commit": {"message": "chore(release): 1.2.3\n\nDispat proposal", "verification": {"verified": True}},
        }

    monkeypatch.setattr(dispat_proposal, "api", api)
    monkeypatch.setattr(dispat_proposal.subprocess, "check_output", lambda *args, **kwargs: "d" * 40)
    monkeypatch.setenv("GITHUB_REPOSITORY_OWNER", "example-org")
    monkeypatch.chdir(tmp_path)
    for name in dispat_proposal.FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("updated")
    dispat_proposal.propose(base, "1.2.4")
    assert [row["path"] for row in writes[0][2]["tree"]] == list(dispat_proposal.FILES)
    assert writes[1][2]["parents"] == [base, old]
    assert writes[2] == (f"git/{ref}", "PATCH", {"sha": new, "force": False})
    assert writes[3] == ("pulls/7", "PATCH", {"title": "chore(release): 1.2.4"})
    writes.clear()
    author["type"] = "User"
    dispat_proposal.propose(base, "1.2.4")
    assert not writes


def test_concurrent_tag_reservation_requires_the_same_revision(tmp_path):
    import subprocess

    job = load_workflow(DISPAT_WORKFLOW)["jobs"]["dispat"]
    script = next(step for step in job["steps"] if step.get("id") == "release")["run"]
    stub = """git() { return 1; }
    gh() {
      if [[ "$2" == "--method" ]]; then return 1; fi
      echo "$REMOTE_SHA"
    }
    """
    for remote, matches in [("a" * 40, True), ("b" * 40, False)]:
        output = tmp_path / remote
        result = subprocess.run(
            ["bash", "-c", stub + script],
            env={
                "VERSION": "1.2.3",
                "GITHUB_REPOSITORY": "example-org/store",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_SHA": "a" * 40,
                "REMOTE_SHA": remote,
            },
            check=False,
        )
        assert (result.returncode == 0) is matches
        assert output.exists() is matches
