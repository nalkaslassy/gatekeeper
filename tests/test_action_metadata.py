from pathlib import Path
import re

import yaml


def test_root_action_is_focused_on_trust_review():
    path = Path("action.yml")
    assert path.exists()
    action = yaml.safe_load(path.read_text())

    assert action["runs"]["using"] == "composite"
    assert "online-content" in action["inputs"]
    steps = action["runs"]["steps"]
    combined = "\n".join(str(step) for step in steps)
    assert "gatekeeper-trust-drift" in combined
    assert 'bin/gatekeeper" review' in combined
    assert "gatekeeper scan" not in combined
    assert not Path("action/action.yml").exists()


def test_root_action_uses_pr_base_commit_trust_snapshot():
    combined = Path("action.yml").read_text()
    assert "GITHUB_BASE_REF" in combined
    assert "git fetch --no-tags --depth=1 origin" in combined
    assert "github.event.pull_request.base.sha" in combined
    assert 'git fetch --no-tags --depth=1 origin "$GATEKEEPER_BASE_SHA"' in combined
    assert 'git show "${GATEKEEPER_BASE_SHA}:${BASELINE_OBJECT}"' in combined
    assert "FETCH_HEAD:" not in combined
    assert "ARGS+=(--baseline" in combined
    assert "Commit a trust snapshot to the base branch" in combined


def test_executable_workflows_pin_external_actions_to_commit_shas():
    files = [
        Path("action.yml"),
        Path(".github/workflows/ci.yml"),
        Path(".github/workflows/release.yml"),
        Path(".github/workflows/real-world-eval.yml"),
        Path(".github/workflows/public-release-smoke.yml"),
        Path(".github/workflows/dependency-audit.yml"),
        Path(".github/workflows/launch-acceptance.yml"),
    ]
    uses_pattern = re.compile(r"^\s*uses:\s*([^@\s]+)@([^\s#]+)", re.MULTILINE)
    sha_pattern = re.compile(r"^[0-9a-f]{40}$")

    found = []
    for path in files:
        for action_name, ref in uses_pattern.findall(path.read_text()):
            found.append((path, action_name, ref))
            assert sha_pattern.fullmatch(ref), (
                f"{path}: {action_name}@{ref} is not pinned to a 40-char commit SHA"
            )

    assert found


def test_action_summary_disambiguates_duplicate_package_instances():
    combined = Path("action.yml").read_text()
    assert "| Severity | Package | Locator | Rule | Why | Next step |" in combined
    assert 'event.get("locator")' in combined


def test_dependabot_tracks_actions_and_python_dependencies():
    config = yaml.safe_load(Path(".github/dependabot.yml").read_text())
    updates = config["updates"]
    ecosystems = {entry["package-ecosystem"] for entry in updates}
    assert ecosystems == {"github-actions", "pip"}

    pip_entry = next(
        entry for entry in updates if entry["package-ecosystem"] == "pip"
    )
    allowed = {item["dependency-name"] for item in pip_entry["allow"]}
    assert allowed == {"pytest", "build", "ruff", "bandit", "typer", "rich", "pyyaml", "tomli"}


def test_sha_pins_keep_version_comments():
    files = [
        Path("action.yml"),
        Path(".github/workflows/ci.yml"),
        Path(".github/workflows/release.yml"),
        Path(".github/workflows/real-world-eval.yml"),
        Path(".github/workflows/public-release-smoke.yml"),
        Path(".github/workflows/dependency-audit.yml"),
        Path(".github/workflows/launch-acceptance.yml"),
    ]
    for path in files:
        for line in path.read_text().splitlines():
            if "uses:" not in line:
                continue
            assert " # " in line, (
                f"{path}: pinned action is missing a human-readable version comment"
            )


def test_ci_persists_benchmark_evidence():
    ci = Path(".github/workflows/ci.yml").read_text()
    assert "benchmark-results.json" in ci
    assert "gatekeeper-benchmark-results" in ci
    assert "if-no-files-found: error" in ci


def test_real_world_evaluation_uses_immutable_external_refs():
    workflow = Path(".github/workflows/real-world-eval.yml").read_text()
    cases = yaml.safe_load(workflow)["jobs"]["evaluate"]["strategy"]["matrix"]["include"]
    assert len(cases) == 15
    assert len({case["slug"] for case in cases}) == len(cases)
    # Adjacent transitions may legitimately share a release commit.
    pairs = {(c["repository"], c["baseline_ref"], c["candidate_ref"]) for c in cases}
    assert len(pairs) == len(cases)
    for case in cases:
        assert re.fullmatch(r"[0-9a-f]{40}", case["baseline_ref"])
        assert re.fullmatch(r"[0-9a-f]{40}", case["candidate_ref"])
        assert case["baseline_ref"] != case["candidate_ref"]
    assert [c["expected_decision"] for c in cases] == [
        "pass", "pass", "pass", "coverage-error", "pass",
    ] + ["observe"] * 10
    assert "EVALUATION_COVERAGE_ERROR" in workflow
    assert "assert result.returncode == 2" in workflow
    assert "assert not output.exists()" in workflow
    assert "EVALUATION_SUMMARY" in workflow
    assert "severity_counts" in workflow
    assert 'expected != "observe" and decision != expected' in workflow
    assert "Observation case had no modeled package changes" in workflow
    assert "workflow_dispatch:" in workflow
    assert "branches: [main]" in workflow
    assert "real-world-result.json" in workflow


def test_ci_validates_both_publish_artifacts():
    ci = Path(".github/workflows/ci.yml").read_text()
    assert "twine check dist/*" in ci
    assert "pip install dist/*.whl" in ci
    assert "pip install dist/*.tar.gz" in ci
    assert 'Path("pyproject.toml").read_text()' in ci
    assert 'version("gatekeeper-trust-drift") == expected' in ci


def test_release_refuses_tag_version_mismatch():
    release = Path(".github/workflows/release.yml").read_text()
    assert 'TAG_VERSION="${GITHUB_REF_NAME#v}"' in release
    assert 'data["project"]["version"]' in release
    assert 'Tag version $TAG_VERSION does not match pyproject version $PACKAGE_VERSION' in release


def test_real_world_evaluation_runs_for_adapter_changes_and_requires_lockfiles():
    workflow = Path(".github/workflows/real-world-eval.yml").read_text()
    assert workflow.count('"gatekeeper_cli/trust_adapters/**"') == 2
    assert workflow.count('"gatekeeper_cli/main.py"') == 2
    assert "test -f target-old/package-lock.json" in workflow
    assert "test -f target-new/package-lock.json" in workflow
    assert "Expected nonempty npm baseline" in workflow
    assert "Candidate snapshot unexpectedly empty" in workflow


def test_release_configuration_matches_package_version():
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    action = yaml.safe_load(Path("action.yml").read_text())
    assert action["inputs"]["version"]["default"] == version
    assert f"gatekeeper@v{version}" in Path("action/example-workflow.yml").read_text()
    assert f"=={version}" in Path("README.md").read_text()
    assert f"## [{version}]" in Path("CHANGELOG.md").read_text()


def test_public_smoke_is_called_from_release_and_uses_tagged_action():
    release = yaml.safe_load(Path(".github/workflows/release.yml").read_text())
    assert release["jobs"]["public-smoke"]["needs"] == "github-release"
    assert release["jobs"]["public-smoke"]["uses"] == "./.github/workflows/public-release-smoke.yml"
    smoke = Path(".github/workflows/public-release-smoke.yml").read_text()
    assert "workflow_call:" in smoke
    assert "uses: ./ " in smoke
    assert "GITHUB_REF_NAME" in smoke
    assert "https://pypi.org/simple" in smoke
    assert 'test "$CODE" -eq 1' in smoke


def test_release_demo_uses_installed_package_outside_source_tree():
    ci = Path(".github/workflows/ci.yml").read_text()
    smoke = Path(".github/workflows/public-release-smoke.yml").read_text()
    assert '(cd "$RUNNER_TEMP" && /tmp/gatekeeper-wheel/bin/python "$GITHUB_WORKSPACE/examples/offline_demo.py")' in ci
    assert '(cd "$RUNNER_TEMP" && /tmp/gatekeeper-sdist/bin/python "$GITHUB_WORKSPACE/examples/offline_demo.py")' in ci
    assert 'cd "$RUNNER_TEMP"' in smoke
    assert '"$RUNNER_TEMP/gatekeeper-public/bin/python" "$GITHUB_WORKSPACE/examples/offline_demo.py"' in smoke


def test_dependency_audit_resolves_published_package_without_installing_it():
    workflow = Path(".github/workflows/dependency-audit.yml").read_text()
    assert "--dry-run --ignore-installed --only-binary=:all:" in workflow
    assert "--strict --no-deps --disable-pip" in workflow
    assert "-s osv" in workflow and "-s pypi" in workflow
    assert "schedule:" in workflow
    assert "contents: read" in workflow
    assert "--ignore-vuln" not in workflow
    assert "audit/resolution.json" in workflow
    assert "audit/resolved.txt" in workflow
    assert "audit/osv.json" in workflow and "audit/pypi.json" in workflow
    config = yaml.safe_load(workflow)
    job = config["jobs"]["audit"]
    assert job["strategy"]["matrix"]["profile"] == ["runtime", "analyzers", "full"]
    assert job["strategy"]["matrix"]["python"] == ["3.10", "3.12", "3.15"]
    assert 'target="$target[analyzers]"' in workflow
    assert "scripts/validate_dependency_audit.py audit" in workflow
    assert "persist-credentials: false" in workflow
    assert "security/resolved-dependency-audit" not in workflow
    assert "github.event.pull_request.head.repo.full_name == github.repository" in job["if"]


def test_release_audit_lifecycle_is_separate_from_candidate_version():
    workflow = Path(".github/workflows/dependency-audit.yml").read_text()
    audit = yaml.safe_load(workflow)
    triggers = audit.get("on", audit.get(True))
    assert triggers["workflow_call"]["inputs"]["release_tag"]["required"] is True
    assert audit["jobs"]["audit"]["needs"] == "select-release"
    assert audit["jobs"]["audit"]["env"]["RELEASE_VERSION"] == "${{ needs.select-release.outputs.version }}"
    assert "/releases/latest" in workflow
    assert "/releases/tags/$TAG" in workflow
    assert 'TAG="$REQUESTED_TAG"' in workflow
    assert "not the source candidate" in workflow
    assert "pyproject.toml" not in audit["jobs"]["select-release"]["steps"][0]["run"]
    release = yaml.safe_load(Path(".github/workflows/release.yml").read_text())
    post = release["jobs"]["published-dependency-audit"]
    assert post["needs"] == "public-smoke"
    assert post["with"]["release_tag"] == "${{ github.ref_name }}"
    assert post["uses"] == "./.github/workflows/dependency-audit.yml"


def test_release_requires_exact_successful_main_ci():
    release = Path(".github/workflows/release.yml").read_text()
    assert "git rev-parse HEAD" in release
    assert "head_sha=$COMMIT&branch=main&event=push&status=success" in release
    assert '.head_sha == $commit' in release
    assert '.conclusion == "success"' in release


def test_runtime_requires_fixed_pyyaml_version():
    from packaging.requirements import Requirement
    from packaging.version import Version
    try:
        import tomllib
    except ModuleNotFoundError:
        import tomli as tomllib

    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    requirements = [Requirement(item) for item in project["dependencies"]]
    requirement = next(item for item in requirements if item.name.lower() == "pyyaml")
    assert any(
        spec.operator in {">=", ">"} and Version(spec.version) >= Version("6.0.5")
        for spec in requirement.specifier
    )
    assert not requirement.specifier.contains("6.0.4", prereleases=True)
    assert requirement.specifier.contains(yaml.__version__)
