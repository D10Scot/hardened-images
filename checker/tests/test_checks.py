"""Break-check tests: the conformant fixture passes, and each mutation fails with its check ID and
mechanism text (STANDARD 13). A check whose mutation passes is hollow and blocks merge."""
from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixture"
sys.path.insert(0, str(ROOT / "checker"))
import check  # noqa: E402


def run_checker(repo: Path, today: str = "2026-11-29") -> list[dict]:
    c = check.Checker(repo, "D10Scot/hardened-images", check.dt.date.fromisoformat(today))
    c.run_offline()
    return c.findings


def sub(path: Path, old: str, new: str, count: int = 1) -> None:
    t = path.read_text()
    assert old in t, f"mutation anchor {old!r} not found in {path.name}"
    path.write_text(t.replace(old, new, count))


def _ignore_pair(r: Path, expires: str) -> None:
    (r / ".trivyignore.yaml").write_text(f"vulnerabilities:\n  - {{id: CVE-2026-1, statement: x, expired_at: {expires}}}\n")
    (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n")


# name -> (check id, expected message fragment, mutation(repo_path))
def _renovate(extra):
    """Write a renovate.json that extends the preset correctly and adds `extra`."""
    return lambda r: (r / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], **extra}))


def _second_config(rel, text):
    def mut(r):
        (r / rel).parent.mkdir(parents=True, exist_ok=True)
        (r / rel).write_text(text)
    return mut


MUTATIONS = {
    "C01_readme_missing": ("C01", "required file missing: README.md", lambda r: (r / "README.md").unlink()),
    "C01_readme_without_slsa_claim": ("C01", "SLSA claim line", lambda r: sub(r / "README.md", "- **SLSA claim:**", "- SLSA:")),
    "C02_from_tag_only": ("C02", "FROM not digest-pinned", lambda r: sub(r / "Dockerfile", "dhi.io/static:20250419@sha256:a8b4393a4c9022a9cd165ccb713bb5bb9cd6c847e5e93015c9b37c82cd6ef83c", "dhi.io/static:20250419")),
    "C02_syntax_frontend_unpinned": ("C02", "syntax= frontend not digest-pinned", lambda r: sub(r / "Dockerfile", "docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183", "docker/dockerfile:1")),
    "C02_final_stage_non_dhi": ("C02", "final stage is not a dhi.io image", lambda r: sub(r / "Dockerfile", "FROM dhi.io/static:20250419@", "FROM docker.io/library/busybox:1@")),
    "C02_mount_from_tag_only": ("C02", "RUN --mount from= not digest-pinned", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nRUN --mount=type=bind,from=alpine:latest,target=/a cp /a/bin/busybox /tmp/bb\n")),
    "C02_add_url_without_checksum": ("C02", "remote ADD has no `--checksum=sha256:<64hex>`", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://example.com/tool.tar.gz /tmp/\n")),
    "C02_add_git_unpinned": ("C02", "git source is not pinned to a 40-hex commit", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://github.com/traefik/whoami.git#v1.11.0 /tmp/w\n")),
    "C02_final_stage_dev_variant": ("C02", "final stage uses a -dev variant", lambda r: sub(r / "Dockerfile", "FROM dhi.io/static:20250419@", "FROM dhi.io/static:20250419-dev@")),
    "C02_escape_directive_hides_from": ("C02", "`# escape=` parser directive", lambda r: sub(r / "Dockerfile", "# renovate: datasource", "# escape=`\n# renovate: datasource")),
    "C02_heredoc_run": ("C02", "heredoc", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nRUN <<EOF\ntrue\nEOF\n")),
    "C02_mount_from_uppercase_key": ("C02", "RUN --mount from= not digest-pinned", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nRUN --mount=type=bind,FROM=alpine:3.20,target=/a true\n")),
    "C02_mount_from_quoted_field": ("C02", "RUN --mount from= not digest-pinned", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nRUN --mount=type=bind,\"from=alpine:3.20\",target=/a true\n")),
    # Review 3 (R3) parser differentials: the exact constructs the reviewer reproduced against BuildKit.
    "C02_r3_syntax_ref_with_a_path_segment": ("C02", "syntax= frontend not digest-pinned", lambda r: sub(r / "Dockerfile", "docker/dockerfile:1@", "docker/dockerfile:1/evil@")),
    "C02_r3_double_backslash_continuation": ("C02", "line ends with two or more backslashes", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nENV X=a\\\\\nFROM busybox:latest\n")),
    "C02_r3_tab_after_from": ("C02", "FROM not digest-pinned: busybox:latest", lambda r: sub(r / "Dockerfile", "\nFROM dhi.io/static:", "\nFROM\tbusybox:latest\nRUN true\n\nFROM dhi.io/static:") or sub(r / "Dockerfile", "USER 65532:65532", "COPY --from=1 /etc/alpine-release /x\nUSER 65532:65532")),
    "C02_r3_stage_named_like_its_own_base": ("C02", "FROM not digest-pinned: golang", lambda r: sub(r / "Dockerfile", "\nFROM dhi.io/static:", "\nFROM golang AS golang\nCOPY --from=golang /x /y\n\nFROM dhi.io/static:")),
    "C02_r3_copy_from_own_stage_is_an_image": ("C02", "COPY --from not digest-pinned: golang", lambda r: sub(r / "Dockerfile", "\nFROM dhi.io/static:", "\nFROM dhi.io/golang:1.26-dev@sha256:1b67e5ba98ad99ef3822ff47ee24e01ce5a15c00985006730361eab247dd8a27 AS golang\nCOPY --from=golang /x /y\n\nFROM dhi.io/static:")),
    "C02_r3_uppercase_syntax_directive": ("C02", "parser directive `SYNTAX=` is not modelled", lambda r: (r / "Dockerfile").write_text("# SYNTAX=evil/frontend\n" + (r / "Dockerfile").read_text())),
    "C02_r3_blank_line_inside_continuation": ("C02", "final stage uses a -dev variant", lambda r: sub(r / "Dockerfile", "\nFROM dhi.io/static:", "\nCOPY l /l \\\n\nFROM dhi.io/static:")),
    "C02_r3_slash_slash_syntax_directive": ("C02", "`//` parser directive `syntax=`", lambda r: (r / "Dockerfile").write_text("// syntax=evil\n" + (r / "Dockerfile").read_text())),
    "C02_r3_slash_slash_line_is_not_an_instruction": ("C02", "is not a Dockerfile instruction keyword", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\n// FROM evil\n")),
    "C02_r3_second_syntax_directive": ("C02", "more than one `# syntax=` directive", lambda r: sub(r / "Dockerfile", "# renovate: datasource", "# syntax=evil/frontend\n# renovate: datasource")),
    "C02_r3_syntax_directive_not_exact_form": ("C02", "syntax directive must be written exactly `# syntax=<ref>`", lambda r: sub(r / "Dockerfile", "# syntax=docker/dockerfile:1@", "#syntax=docker/dockerfile:1@")),
    "C02_r3_onbuild": ("C02", "ONBUILD instructions are not modelled", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nONBUILD RUN true\n")),
    "C02_r3_add_url_from_arg": ("C02", "contains `$`, a quote or a backslash", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nARG S=https\nADD ${S}://example.com/a.tar /a\n")),
    "C02_r3_add_url_quoted": ("C02", "contains `$`, a quote or a backslash", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", 'WORKDIR /src\nADD "https://example.com/a.tar" /a\n')),
    "C02_r3_add_json_form_not_a_string_list": ("C02", "JSON-form ADD is not a JSON list of strings", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", 'WORKDIR /src\nADD [1, "/a"]\n')),
    "C02_r3_add_json_form_unparseable": ("C02", "JSON-form ADD does not parse as JSON", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD ['https://example.com/a.tar', '/a']\n")),
    "C02_r3_add_git_double_fragment": ("C02", "git source is not pinned to a 40-hex commit", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://github.com/traefik/whoami.git#main:" + "a" * 40 + "#" + "a" * 40 + " /s\n")),
    "C02_r3_add_git_query_in_url": ("C02", "git source is not pinned to a 40-hex commit", lambda r: sub(r / "Dockerfile", "WORKDIR /src\n", "WORKDIR /src\nADD https://github.com/traefik/whoami.git?tag=v1#" + "a" * 40 + " /s\n")),
    "C06_no_licence_notices": ("C06", "ships no licence notices", lambda r: sub(r / "Dockerfile", "COPY --from=build --chown=65532:65532 /src/LICENSE /usr/share/doc/whoami/LICENSE\nCOPY --from=build --chown=65532:65532 /out/licenses/ /usr/share/doc/whoami/third-party/\n", "")),
    "C03_action_unpinned": ("C03", "not pinned to a 40-hex SHA", lambda r: sub(r / ".github/workflows/lint.yml", "@" + "0" * 40 + "  # v0.0.0", "@main")),
    "C03_action_sha_without_version_comment": ("C03", "not pinned to a 40-hex SHA with a `# vX.Y.Z` comment", lambda r: sub(r / ".github/workflows/lint.yml", "  # v0.0.0", "")),
    "C04_renovate_automerge_true": ("C04", "automerge: true outside the preset", lambda r: (r / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], "packageRules": [{"matchManagers": ["github-actions"], "automerge": True}]}))),
    "C04_renovate_release_age_one_day": ("C04", "'minimumReleaseAge' is not an allowed key", lambda r: (r / "renovate.json").write_text(json.dumps({"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], "minimumReleaseAge": "1 day"}))),
    "C04_alias_automergeMajor": ("C04", "'automergeMajor' is not an allowed key", _renovate({"automergeMajor": True})),
    "C04_alias_automergeMajor_in_package_rule": ("C04", "'automergeMajor' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "automergeMajor": True}]})),
    "C04_alias_automergeMinor": ("C04", "'automergeMinor' is not an allowed key", _renovate({"automergeMinor": True})),
    "C04_alias_automergeMinor_in_package_rule": ("C04", "'automergeMinor' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "automergeMinor": True}]})),
    "C04_alias_automergePatch": ("C04", "'automergePatch' is not an allowed key", _renovate({"automergePatch": True})),
    "C04_alias_automergePatch_in_package_rule": ("C04", "'automergePatch' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "automergePatch": True}]})),
    "C04_alias_stabilityDays": ("C04", "'stabilityDays' is not an allowed key", _renovate({"stabilityDays": 0})),
    "C04_alias_stabilityDays_in_package_rule": ("C04", "'stabilityDays' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "stabilityDays": 0}]})),
    "C04_alias_unpublishSafe": ("C04", "'unpublishSafe' is not an allowed key", _renovate({"unpublishSafe": True})),
    "C04_alias_unpublishSafe_in_package_rule": ("C04", "'unpublishSafe' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "unpublishSafe": True}]})),
    "C04_alias_requiredStatusChecks": ("C04", "'requiredStatusChecks' is not an allowed key", _renovate({"requiredStatusChecks": None})),
    "C04_alias_requiredStatusChecks_in_package_rule": ("C04", "'requiredStatusChecks' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "requiredStatusChecks": None}]})),
    "C04_alias_gitLabAutomerge": ("C04", "'gitLabAutomerge' is not an allowed key", _renovate({"gitLabAutomerge": True})),
    "C04_alias_gitLabAutomerge_in_package_rule": ("C04", "'gitLabAutomerge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "gitLabAutomerge": True}]})),
    "C04_alias_azureAutoComplete": ("C04", "'azureAutoComplete' is not an allowed key", _renovate({"azureAutoComplete": True})),
    "C04_alias_azureAutoComplete_in_package_rule": ("C04", "'azureAutoComplete' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "azureAutoComplete": True}]})),
    "C04_key_packages": ("C04", "'packages' is not an allowed key", _renovate({"packages": [{"automerge": True}]})),
    "C04_key_devDependencies": ("C04", "'devDependencies' is not an allowed key", _renovate({"devDependencies": {"automerge": True}})),
    "C04_key_pathRules": ("C04", "'pathRules' is not an allowed key", _renovate({"pathRules": [{"paths": ["x"], "automerge": True}]})),
    "C04_key_packageFiles": ("C04", "'packageFiles' is not an allowed key", _renovate({"packageFiles": [{"packageFile": "x", "automerge": True}]})),
    "C04_key_vulnerabilityAlerts": ("C04", "'vulnerabilityAlerts' is not an allowed key", _renovate({"vulnerabilityAlerts": {"extends": [":automergeAll"]}})),
    "C04_key_force": ("C04", "'force' is not an allowed key", _renovate({"force": {"automerge": True}})),
    "C04_key_major": ("C04", "'major' is not an allowed key", _renovate({"major": {"automerge": True}})),
    "C04_key_ignoreTests": ("C04", "'ignoreTests' is not an allowed key", _renovate({"ignoreTests": True})),
    "C04_key_minimumReleaseAgeBehaviour": ("C04", "'minimumReleaseAgeBehaviour' is not an allowed key", _renovate({"minimumReleaseAgeBehaviour": "timestamp-optional"})),
    "C04_key_platformAutomerge": ("C04", "'platformAutomerge' is not an allowed key", _renovate({"platformAutomerge": True})),
    "C04_key_automergeType": ("C04", "'automergeType' is not an allowed key", _renovate({"automergeType": "branch"})),
    "C04_key_internalChecksFilter": ("C04", "'internalChecksFilter' is not an allowed key", _renovate({"internalChecksFilter": "none"})),
    "C04_key_ignorePresets": ("C04", "'ignorePresets' is not an allowed key", _renovate({"ignorePresets": [":x"]})),
    "C04_key_schedule": ("C04", "'schedule' is not an allowed key", _renovate({"schedule": ["at any time"]})),
    "C04_key_enabledManagers": ("C04", "'enabledManagers' is not an allowed key", _renovate({"enabledManagers": ["npm"]})),
    "C04_key_timezone": ("C04", "'timezone' is not an allowed key", _renovate({"timezone": "Pacific/Auckland"})),
    "C04_key_customManagers": ("C04", "'customManagers' is not an allowed key", _renovate({"customManagers": []})),
    "C04_key_enabled": ("C04", "'enabled' is not an allowed key", _renovate({"enabled": False})),
    "C04_key_Automerge": ("C04", "'Automerge' is not an allowed key", _renovate({"Automerge": True})),
    "C04_automerge_string_any": ("C04", "automerge: true outside", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "automerge": "any"}]})),
    "C04_nested_behaviour_in_package_rule": ("C04", "'minimumReleaseAgeBehaviour' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAgeBehaviour": "timestamp-optional"}]})),
    "C04_extends_in_package_rule": ("C04", "'extends' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "extends": [":automergeAll"]}]})),
    "C04_enabled_in_package_rule": ("C04", "'enabled' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "enabled": True}]})),
    "C04_object_as_matcher_value": ("C04", "`matchPackageNames` must be a list of strings", _renovate({"packageRules": [{"matchPackageNames": {"automerge": True}}]})),
    "C04_package_rules_not_a_list": ("C04", "packageRules must be a list of objects", _renovate({"packageRules": {"automerge": True}})),
    # `minimumReleaseAge` is not settable, in any form. In the pinned image (44.264.1) `renovate-config-validator --strict`
    # accepts null, "soon" and "30\tdays" (it rejects a number), and `durationToMs` reads all three as no wait at all.
    "C04_release_age_tab": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "30\tdays"}]})),
    "C04_release_age_long_padding": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "30" + " " * 200 + "days"}]})),
    "C04_release_age_leading_zeros": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "0030 days"}]})),
    "C04_release_age_trailing_newline": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "30 days\n"}]})),
    "C04_release_age_sub_day_unit": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "1000 hours"}]})),
    "C04_release_age_number": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": 30}]})),
    "C04_release_age_null": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": None}]})),
    "C04_release_age_list": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": ["30 days"]}]})),
    "C04_release_age_canonical": ("C04", "'minimumReleaseAge' is not an allowed key", _renovate({"packageRules": [{"matchManagers": ["github-actions"], "minimumReleaseAge": "30 days"}]})),
    "C04_duplicate_key": ("C04", "duplicate key 'packageRules'", lambda r: (r / "renovate.json").write_text('{"extends": ["github>D10Scot/hardened-images//renovate/image#v0.0.0"], "packageRules": [], "packageRules": []}')),
    "C04_preset_tag_with_a_newline": ("C04", "extends must be exactly", lambda r: sub(r / "renovate.json", "#v0.0.0", "#v0.0.0\\n")),
    "C04_second_config_renovate.jsonc": ("C04", "a second Renovate config location", _second_config("renovate.jsonc", "{}")),
    "C04_second_config_renovate.json5": ("C04", "a second Renovate config location", _second_config("renovate.json5", "{}")),
    "C04_second_config_.github/renovate.json": ("C04", "a second Renovate config location", _second_config(".github/renovate.json", "{}")),
    "C04_second_config_.github/renovate.jsonc": ("C04", "a second Renovate config location", _second_config(".github/renovate.jsonc", "{}")),
    "C04_second_config_.github/renovate.json5": ("C04", "a second Renovate config location", _second_config(".github/renovate.json5", "{}")),
    "C04_second_config_.gitlab/renovate.json": ("C04", "a second Renovate config location", _second_config(".gitlab/renovate.json", "{}")),
    "C04_second_config_.gitlab/renovate.jsonc": ("C04", "a second Renovate config location", _second_config(".gitlab/renovate.jsonc", "{}")),
    "C04_second_config_.gitlab/renovate.json5": ("C04", "a second Renovate config location", _second_config(".gitlab/renovate.json5", "{}")),
    "C04_second_config_.renovaterc": ("C04", "a second Renovate config location", _second_config(".renovaterc", "{}")),
    "C04_second_config_.renovaterc.json": ("C04", "a second Renovate config location", _second_config(".renovaterc.json", "{}")),
    "C04_second_config_.renovaterc.jsonc": ("C04", "a second Renovate config location", _second_config(".renovaterc.jsonc", "{}")),
    "C04_second_config_.renovaterc.json5": ("C04", "a second Renovate config location", _second_config(".renovaterc.json5", "{}")),
    "C04_second_config_package_json": ("C04", "a `renovate` key is a second", _second_config("package.json", '{"renovate": {"automerge": true}}')),
    "C04_root_is_a_list": ("C04", 'renovate.json must be a JSON object', lambda r: (r / "renovate.json").write_bytes(b'[]')),
    "C04_root_is_null": ("C04", 'renovate.json must be a JSON object', lambda r: (r / "renovate.json").write_bytes(b'null')),
    "C04_root_is_a_string": ("C04", 'renovate.json must be a JSON object', lambda r: (r / "renovate.json").write_bytes(b'"x"')),
    "C04_not_utf8": ("C04", 'invalid JSON', lambda r: (r / "renovate.json").write_bytes(b'{"a": "\xff"}')),
    "C04_utf16": ("C04", 'invalid JSON', lambda r: (r / "renovate.json").write_bytes(b'\xff\xfe{\x00"\x00e\x00x\x00t\x00e\x00n\x00d\x00s\x00"\x00:\x00 \x00[\x00]\x00}\x00')),
    "C04_extreme_nesting": ("C04", 'invalid JSON', lambda r: (r / "renovate.json").write_text("[" * 100000 + "]" * 100000)),
    "C04_over_long_integer": ("C04", 'invalid JSON', lambda r: (r / "renovate.json").write_text("1" * 5000)),
    "C04_rule_without_a_matcher": ("C04", 'no match* key applies to every dependency', _renovate({"packageRules": [{"automerge": False, "addLabels": ["x"]}]})),
    "C04_package_json_not_utf8": ("C04", 'a `renovate` key is a second', lambda r: (r / "package.json").write_bytes(b'{"name": "\xff", "renovate": {}}')),
    "C04_package_json_extreme_nesting": ("C04", 'too deeply nested or too large', _second_config("package.json", '{"renovate": ' + "[" * 100000 + "]" * 100000 + "}")),
    "C04_preset_tag_in_other_digits": ("C04", 'extends must be exactly', _renovate({"extends": ["github>D10Scot/hardened-images//renovate/image#v\u0661.0.0"]})),
    "C04_renovate_preset_untagged": ("C04", "extends must be exactly the central preset pinned to a release tag", lambda r: sub(r / "renovate.json", "#v0.0.0", "")),
    "C05_secrets_inherit": ("C05", "secrets: inherit", lambda r: sub(r / ".github/workflows/build.yml", "    secrets:\n      DHI_USERNAME: ${{ secrets.DHI_USERNAME }}\n      DHI_TOKEN: ${{ secrets.DHI_TOKEN }}\n  main:", "    secrets: inherit\n  main:")),
    "C05_pr_and_main_pin_different_shas": ("C05", "pin different central SHAs", lambda r: sub(r / ".github/workflows/build.yml", "publish-image.yml@" + "0" * 40, "publish-image.yml@" + "1" * 40)),
    "C05_paths_filter_on_required_workflow": ("C05", "leaves the required check pending", lambda r: sub(r / ".github/workflows/build.yml", "  pull_request:", "  pull_request:\n    paths: ['src/**']")),
    "C05_main_job_gains_extra_permission": ("C05", "differs from the canonical template", lambda r: sub(r / ".github/workflows/build.yml", "      artifact-metadata: write", "      artifact-metadata: write\n      issues: write")),
    "C06_run_in_final_stage": ("C06", "RUN in the final stage", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "RUN true\nUSER 65532:65532")),
    "C06_user_root": ("C06", "USER is root", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER 0:0")),
    "C06_user_root_leading_zeros": ("C06", "USER is root", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER 000:0")),
    "C06_user_by_name": ("C06", "USER must be numeric", lambda r: sub(r / "Dockerfile", "USER 65532:65532", "USER nonroot")),
    "C06_privileged_port": ("C06", "below 1024", lambda r: sub(r / "Dockerfile", "EXPOSE 8080", "EXPOSE 80")),
    "C07_user_root_leading_zeros": ("C07", "is root (UID 0)", lambda r: sub(r / "hardening.yaml", 'user: "65532:65532"', 'user: "000:0"')),
    "C07_cap_add_without_reason": ("C07", "cap_add entry needs cap and reason", lambda r: sub(r / "hardening.yaml", "cap_add: []", "cap_add:\n  - {cap: NET_ADMIN}")),
    "C07_read_only_false_without_reason": ("C07", "read_only: false requires read_only_reason", lambda r: sub(r / "hardening.yaml", "read_only: true", "read_only: false")),
    "C07_exception_expired": ("C07", "expired on 2026-01-01", lambda r: sub(r / "hardening.yaml", "exceptions: []", "exceptions:\n  - {rule: 'fs:/bin/sh', reason: x, expires: 2026-01-01}")),
    "C07_egress_host_without_reason": ("C07", "egress.build entry needs host and reason", lambda r: sub(r / "hardening.yaml", "    - {host: proxy.golang.org, reason: \"go module download (go.sum verified, GOFLAGS=-mod=readonly)\"}", "    - {host: proxy.golang.org}")),
    "C07_egress_host_wildcard": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: '*.golang.org',")),
    "C07_egress_host_port": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: 'proxy.golang.org:443',")),
    "C07_egress_host_scheme": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: 'https://proxy.golang.org',")),
    "C07_egress_host_ip": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: '10.0.0.1',")),
    "C07_egress_host_uppercase": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: 'Proxy.Golang.org',")),
    "C07_egress_host_nodot": ("C07", "egress.build host", lambda r: sub(r / "hardening.yaml", "host: proxy.golang.org,", "host: 'localhost',")),
    "C08_version_arg_without_annotation": ("C08", "no `# renovate:` annotation", lambda r: sub(r / "Dockerfile", "# renovate: datasource=github-tags depName=traefik/whoami\n", "")),
    "C08_app_commit_not_40_hex": ("C08", "APP_COMMIT=<40 hex>", lambda r: sub(r / "Dockerfile", "ARG APP_COMMIT=7e57190724ca7c0a74aa7f878b6cefe13b11994f\n", "ARG APP_COMMIT=v1\n")),
    "C08_hardcoded_version_in_run": ("C08", "version-like literal", lambda r: sub(r / "Dockerfile", "RUN git clone", "RUN curl -fsSL https://example.com/tool-1.2.3.tgz -o /tmp/t && git clone")),
    "C09_trivy_entry_expired": ("C09", "exception expired on 2026-01-01", lambda r: ((r / ".trivyignore.yaml").write_text("vulnerabilities:\n  - {id: CVE-2026-1, statement: x, expired_at: 2026-01-01}\n"), (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n"))),
    "C09_trivy_entry_without_expiry": ("C09", "missing or invalid `expired_at`", lambda r: ((r / ".trivyignore.yaml").write_text("vulnerabilities:\n  - {id: CVE-2026-1, statement: x}\n"), (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-1, reason: x}\n"))),
    "C09_grype_id_not_in_trivy": ("C09", "Grype ids and Trivy ids differ", lambda r: (r / ".grype.yaml").write_text("ignore:\n  - {vulnerability: CVE-2026-9, reason: x}\n")),
    "C09_trivy_expiry_beyond_90_days": ("C09", "more than 90 days after the last change", lambda r: _ignore_pair(r, "2027-02-28")),
    "C09_r3_grype_unknown_top_level_key": ("C09", "unknown top-level key(s) ['fail-on-severity']", lambda r: (r / ".grype.yaml").write_text("fail-on-severity: critical\nignore: []\n")),
    "C09_r3_trivy_unknown_top_level_key": ("C09", "unknown top-level key(s) ['misconfigurations']", lambda r: (r / ".trivyignore.yaml").write_text("vulnerabilities: []\nmisconfigurations:\n  - {id: AVD-DS-0002}\n")),
    "C10_verify_block_wrong_repo": ("C10", "generated identity block", lambda r: sub(r / "docs/VERIFY.md", "--certificate-github-workflow-repository D10Scot/hardened-images", "--certificate-github-workflow-repository D10Scot/other")),
    "C10_slsa_claim_unqualified": ("C10", "claim must be", lambda r: sub(r / "docs/SLSA.md", "Designed for L3, not observed:", "SLSA Build L3 reached:")),
    "C07_scan_entry_without_reason": ("C07", "scan.not_installed entry needs", lambda r: sub(r / "hardening.yaml", "exceptions: []", "exceptions: []\nscan:\n  not_installed:\n    - {path: a/package-lock.json}")),
    "C07_scan_glob_path": ("C07", "normalised relative path", lambda r: sub(r / "hardening.yaml", "exceptions: []", "exceptions: []\nscan:\n  not_installed:\n    - {path: 'a/*', reason: x}")),
    "C11_deviation_without_exception": ("C11", "do not match hardening.yaml exceptions", lambda r: sub(r / "docs/known-defects.md", "## Deviations from STANDARD.md\n\n" + "| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |\n| --- | --- | --- | --- | --- | --- |\n", "## Deviations from STANDARD.md\n\n| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |\n| --- | --- | --- | --- | --- | --- |\n| fs:/bin/sh | x | y | z | open | 2026-11-29 |\n")),
    "C11_table_header_missing": ("C11", "required table header is missing", lambda r: sub(r / "docs/known-defects.md", "## Upstream defects carried", "## Upstream defects carried\n\n(no table)\n\n## Other", 1) or sub(r / "docs/known-defects.md", "| ID | Defect | Evidence (file:line or run URL) | Impact | Status | Since |", "| ID | Defect |", 1)),
}


class Conformant(unittest.TestCase):
    def test_untrusted_key_text_cannot_forge_a_workflow_command_or_a_mention(self):
        hostile = "x\n::error::forged `@someone` <b> " + "y" * 500
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            for extra in ({hostile: 1}, {"extends": [hostile]}):
                _renovate(extra)(tmp)
                messages = [f["message"] for f in run_checker(tmp) if f["id"] == "C04"]
                self.assertTrue(messages)
                for m in messages:
                    for bad in ("\n", "::", "@someone", "`@", "<b>", "y" * 100):
                        self.assertNotIn(bad, m)

    def test_every_allowed_key_is_accepted(self):
        rule = {"description": "tighter", "matchManagers": ["github-actions"], "matchDatasources": ["docker"], "matchPackageNames": ["x/y"],
                "matchDepNames": ["x/y"], "matchDepTypes": ["app"], "matchUpdateTypes": ["patch"], "addLabels": ["needs-review"],
                "automerge": False}
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            _renovate({"$schema": "https://docs.renovatebot.com/renovate-schema.json", "packageRules": [rule]})(tmp)
            (tmp / "package.json").write_text('{"name": "x"}')
            self.assertEqual([f for f in run_checker(tmp) if f["id"] == "C04"], [])

    def test_fixture_is_clean(self):
        self.assertEqual(run_checker(FIXTURE), [])


def _make(name):
    cid, frag, mut = MUTATIONS[name]

    def t(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            mut(tmp)
            f = run_checker(tmp)
            hits = [x for x in f if x["id"] == cid and frag in x["message"]]
            self.assertTrue(hits, f"{name}: expected {cid} containing {frag!r}; got {[(x['id'], x['message']) for x in f]}")

    return t


class Mutations(unittest.TestCase):
    pass


for _n in MUTATIONS:
    setattr(Mutations, f"test_{_n}", _make(_n))


class Boundaries(unittest.TestCase):
    def test_ninety_days_is_allowed_ninety_one_is_not(self):
        """Pins the cap itself: neutralising `> 90` (to > 9000 or removing it) reddens the 91-day case,
        and tightening it reddens the 90-day case."""
        for expires, want in (("2027-02-27", False), ("2027-02-28", True)):
            with tempfile.TemporaryDirectory() as d:
                tmp = Path(d) / "f"
                shutil.copytree(FIXTURE, tmp)
                _ignore_pair(tmp, expires)
                hits = [x for x in run_checker(tmp) if x["id"] == "C09" and "90 days" in x["message"]]
                self.assertEqual(bool(hits), want, f"{expires}: {[x['message'] for x in run_checker(tmp)]}")

    def test_dev_final_stage_only_flagged_for_dev(self):
        self.assertEqual([x for x in run_checker(FIXTURE) if "-dev" in x["message"]], [])


class ParserDifferentials(unittest.TestCase):
    """Reviewer repros (review 2 R2-B1): constructs on which a hand parser and BuildKit disagree must fail closed."""

    REPROS = Path("/Users/dion/git/hardened/_notes/review2-repros")

    def test_escape_bypass_dockerfile_is_flagged_and_resolve_refuses(self):
        text = (FIXTURE / "Dockerfile").read_text()
        bypass = text.replace("# renovate:", "# escape=`\n# renovate:", 1).replace(
            "FROM dhi.io/static:", "ENV MARKER=x\\\nFROM alpine:3.20\n\nFROM dhi.io/static:", 1
        ).replace("USER 65532", "COPY --from=1 /etc/alpine-release /x\nUSER 65532", 1)
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d) / "f"
            shutil.copytree(FIXTURE, tmp)
            (tmp / "Dockerfile").write_text(bypass)
            self.assertTrue([x for x in run_checker(tmp) if x["id"] == "C02" and "escape" in x["message"]])
            r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/resolve.py"), "--image", "x", "--context", ".", "--dockerfile", "Dockerfile", "--platforms", "linux/amd64", "--sha", "0" * 40], capture_output=True, text=True, cwd=tmp)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("unsupported construct", r.stderr)

    def test_mount_spec_keys_are_lowercased_and_csv_parsed(self):
        import hlib

        for spec in ("type=bind,FROM=alpine:3.20,target=/a", 'type=bind,"from=alpine:3.20",target=/a', "type=bind,From=alpine:3.20,target=/a"):
            df = hlib.parse_dockerfile(f"FROM scratch\nRUN --mount={spec} true\n")
            self.assertEqual([r for _, r in hlib.mount_from_images(df)], ["alpine:3.20"], spec)
        df = hlib.parse_dockerfile('FROM scratch\nRUN --mount=type=bind,"from=alpine target=/a true\n')
        self.assertEqual([r for _, r in hlib.mount_from_images(df)], ["<unparseable --mount>"])

    def test_ordinary_dockerfile_has_nothing_unsupported(self):
        import hlib

        self.assertEqual(hlib.parse_dockerfile((FIXTURE / "Dockerfile").read_text()).unsupported, [])


class VerifyBasesDigestCheck(unittest.TestCase):
    def _gate(self, lie_index: bool, lie_manifest: bool):
        import hashlib, importlib.util

        spec = importlib.util.spec_from_file_location("vb", ROOT / "scripts/verify_bases.py")
        vb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vb)
        H = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
        prov = json.dumps({"predicateType": vb.PRED_PROV, "subject": [{"digest": {"sha256": "2" * 64}}], "predicate": {"runDetails": {"builder": {"id": "https://github.com/docker-hardened-images/x"}}}}).encode()
        vsa = json.dumps({"predicateType": vb.PRED_VSA, "subject": [{"digest": {"sha256": "2" * 64}}], "predicate": {"verificationResult": "PASSED", "verifiedLevels": ["SLSA_BUILD_LEVEL_3"]}}).encode()
        P = "sha256:" + "2" * 64
        idx = json.dumps({"manifests": [{"digest": P, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        mfs = {pt: json.dumps({"subject": {"digest": P}, "layers": [{"digest": H(b)}]}).encode() for pt, b in ((vb.PRED_PROV, prov), (vb.PRED_VSA, vsa))}
        IDX = "sha256:" + "1" * 64 if lie_index else H(idx)
        A = {pt: ("sha256:" + ("a" if pt == vb.PRED_PROV else "b") * 64) if lie_manifest else H(m) for pt, m in mfs.items()}
        served = {f"/manifests/{IDX}": idx, f"/referrers/{P}": json.dumps({"manifests": [{"artifactType": "application/vnd.in-toto+json", "digest": A[pt], "annotations": {"in-toto.io/predicate-type": pt}} for pt in mfs]}).encode(), f"/blobs/{H(prov)}": prov, f"/blobs/{H(vsa)}": vsa}
        served.update({f"/manifests/{A[pt]}": mfs[pt] for pt in mfs})

        def http(url, token=None, basic=None, accept=None):
            if "/token?" in url:
                return b'{"token":"t"}'
            for k, v in served.items():
                if url.endswith(k):
                    return v
            raise vb.Gate("404 " + url)

        vb.http = http
        vb.cosign_verify = lambda image, key, allow: "tlog"
        vb.summary = []
        vb.gate_dhi(f"dhi.io/static:1@{IDX}", ["linux/amd64"], "k", "https://github.com/docker-hardened-images/", "SLSA_BUILD_LEVEL_3", "b", True)

    def test_honest_registry_passes(self):
        self._gate(False, False)

    def test_index_bytes_not_matching_digest_are_rejected(self):
        with self.assertRaisesRegex(Exception, "index .* served bytes hash to"):
            self._gate(True, False)

    def test_attestation_manifest_bytes_not_matching_digest_are_rejected(self):
        with self.assertRaisesRegex(Exception, "attestation manifest .* served bytes hash to"):
            self._gate(False, True)


class VerifyBasesRedirectAuth(unittest.TestCase):
    """Registries 307 blob GETs to a signed CDN URL. urllib's default forwards Authorization there; the CDN may
    answer 400 (seen intermittently on dhi.io, KD-019). The token must stay on the registry's origin only."""

    @classmethod
    def setUpClass(cls):
        import importlib.util, threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        spec = importlib.util.spec_from_file_location("vb_redir", ROOT / "scripts/verify_bases.py")
        cls.vb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.vb)
        cls.seen = {}

        class CDN(BaseHTTPRequestHandler):
            def do_GET(self):
                cls.seen["cdn"] = self.headers.get("Authorization")
                a = self.headers.get("Authorization")
                if self.path.startswith("/gone"):
                    body = b"<Error><Code>AccessDenied</Code></Error>"
                    self.send_response(403); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                if self.path.startswith("/echo"):
                    body = json.dumps({"errors": [{"code": self.path.split("=", 1)[1]}]}).encode()  # registry JSON: no length cap in the parse
                    self.send_response(400); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                code, body = (400, f"<Error><Code>InvalidArgument</Code><Message>bad {a}</Message></Error>".encode()) if a else (200, b"blob")
                self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.cdn = ThreadingHTTPServer(("127.0.0.1", 0), CDN)

        class Reg(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/v2/r/blobs/x":  # off-origin redirect, signed-URL style
                    self.send_response(307); self.send_header("Location", f"http://127.0.0.1:{cls.cdn.server_port}/b?sig=1"); self.end_headers()
                elif self.path == "/v2/r/blobs/gone":  # off-origin redirect, then the CDN refuses
                    self.send_response(307); self.send_header("Location", f"http://127.0.0.1:{cls.cdn.server_port}/gone?sig=1"); self.end_headers()
                elif self.path == "/v2/r/same":  # same-origin redirect
                    self.send_response(307); self.send_header("Location", "/v2/r/authed"); self.end_headers()
                else:
                    cls.seen["reg"] = self.headers.get("Authorization")
                    ok = self.headers.get("Authorization") == "Bearer t"
                    body = b"authed" if ok else b'{"errors":[{"code":"UNAUTHORIZED","message":"token wrong"}]}'
                    self.send_response(200 if ok else 401); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

            def log_message(self, *a):
                pass

        cls.reg = ThreadingHTTPServer(("127.0.0.1", 0), Reg)
        for s in (cls.cdn, cls.reg):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.reg.server_port}"

    @classmethod
    def tearDownClass(cls):
        for s in (cls.cdn, cls.reg):
            s.shutdown(); s.server_close()

    def test_token_is_not_sent_to_an_off_origin_redirect(self):
        self.assertEqual(self.vb.http(f"{self.base}/v2/r/blobs/x", "t"), b"blob", "Authorization was forwarded to the CDN origin")
        self.assertIsNone(self.seen.get("cdn"))

    def test_token_is_kept_on_a_same_origin_redirect(self):
        self.assertEqual(self.vb.http(f"{self.base}/v2/r/same", "t"), b"authed", "Authorization was dropped on a same-origin redirect")

    def test_error_names_the_host_that_answered(self):
        with self.assertRaisesRegex(self.vb.Gate, rf"HTTP 401 for {re.escape(self.base)}/v2/r/authed \(answered by 127\.0\.0\.1:{self.reg.server_port}, code UNAUTHORIZED\)"):
            self.vb.http(f"{self.base}/v2/r/authed", "wrong")

    def test_storage_error_code_is_reported_but_the_echoed_token_is_not(self):
        cdn = f"http://127.0.0.1:{self.cdn.server_port}/b?sig=1"
        with self.assertRaises(self.vb.Gate) as cm:
            self.vb.http(cdn, "s3cr3t-token")
        msg = str(cm.exception)
        self.assertNotIn("s3cr3t-token", msg, "the error body (which echoes the token) leaked into the Gate message")
        self.assertNotIn("sig=1", msg, "the signed query leaked into the Gate message")
        self.assertIn("code InvalidArgument", msg, "the storage <Code> is not reported")

    def test_error_after_a_redirect_names_the_cdn_not_the_registry(self):
        with self.assertRaisesRegex(self.vb.Gate, rf"HTTP 403 for {re.escape(self.base)}/v2/r/blobs/gone \(answered by 127\.0\.0\.1:{self.cdn.server_port}, code AccessDenied\)$"):
            self.vb.http(f"{self.base}/v2/r/blobs/gone", "t")

    def test_an_error_code_that_is_not_a_plain_symbol_is_not_printed(self):
        tok = "eyJhbGciOiJSUzI1NiJ9." + "x" * 80  # a JWT-shaped value echoed as the JSON errors[0].code
        with self.assertRaises(self.vb.Gate) as cm:
            self.vb.http(f"http://127.0.0.1:{self.cdn.server_port}/echo?c={tok}", None)
        self.assertNotIn(tok, str(cm.exception), "an over-long or non-symbolic <Code> was printed")
        self.assertIn("code ?)", str(cm.exception))


class VerifyBasesDiffIds(unittest.TestCase):
    """verify_bases extracts the final base's per-platform rootfs.diff_ids, hash-checking the platform manifest and the config blob."""

    def _run(self, lie_config=False, lie_platform=False, no_diff_ids=False):
        import hashlib, importlib.util

        spec = importlib.util.spec_from_file_location("vb", ROOT / "scripts/verify_bases.py")
        vb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vb)
        H = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
        ids = ["sha256:" + "a" * 64, "sha256:" + "b" * 64]
        cfg = json.dumps({"rootfs": {"type": "layers", **({} if no_diff_ids else {"diff_ids": ids})}}).encode()
        CD = "sha256:" + "9" * 64 if lie_config else H(cfg)
        pm = json.dumps({"config": {"digest": CD}, "layers": []}).encode()
        P = "sha256:" + "8" * 64 if lie_platform else H(pm)
        hexP = P.split(":")[1]
        prov = json.dumps({"predicateType": vb.PRED_PROV, "subject": [{"digest": {"sha256": hexP}}], "predicate": {"runDetails": {"builder": {"id": "https://github.com/docker-hardened-images/x"}}}}).encode()
        vsa = json.dumps({"predicateType": vb.PRED_VSA, "subject": [{"digest": {"sha256": hexP}}], "predicate": {"verificationResult": "PASSED", "verifiedLevels": ["SLSA_BUILD_LEVEL_3"]}}).encode()
        idx = json.dumps({"manifests": [{"digest": P, "platform": {"os": "linux", "architecture": "amd64"}}]}).encode()
        mfs = {pt: json.dumps({"subject": {"digest": P}, "layers": [{"digest": H(b)}]}).encode() for pt, b in ((vb.PRED_PROV, prov), (vb.PRED_VSA, vsa))}
        A = {pt: H(m) for pt, m in mfs.items()}
        served = {f"/manifests/{H(idx)}": idx, f"/manifests/{H(pm)}": pm, f"/manifests/{P}": pm, f"/blobs/{H(cfg)}": cfg, f"/blobs/{CD}": cfg,
                  f"/referrers/{P}": json.dumps({"manifests": [{"artifactType": "application/vnd.in-toto+json", "digest": A[pt], "annotations": {"in-toto.io/predicate-type": pt}} for pt in mfs]}).encode(),
                  f"/blobs/{H(prov)}": prov, f"/blobs/{H(vsa)}": vsa}
        served.update({f"/manifests/{A[pt]}": mfs[pt] for pt in mfs})

        def http(url, token=None, basic=None, accept=None):
            if "/token?" in url:
                return b'{"token":"t"}'
            for k, v in served.items():
                if url.endswith(k):
                    return v
            raise vb.Gate("404 " + url)

        vb.http = http
        vb.cosign_verify = lambda image, key, allow: "tlog"
        vb.summary = []
        got: dict = {}
        vb.gate_dhi(f"dhi.io/static:1@{H(idx)}", ["linux/amd64"], "k", "https://github.com/docker-hardened-images/", "SLSA_BUILD_LEVEL_3", "b", True, got)
        return got, ids

    def test_diff_ids_are_extracted_per_platform(self):
        got, ids = self._run()
        self.assertEqual(got, {"linux/amd64": ids})

    def test_config_blob_bytes_not_matching_digest_are_rejected(self):
        with self.assertRaisesRegex(Exception, "config blob digest mismatch"):
            self._run(lie_config=True)

    def test_platform_manifest_bytes_not_matching_digest_are_rejected(self):
        with self.assertRaisesRegex(Exception, "platform manifest .* served bytes hash to|404"):
            self._run(lie_platform=True)

    def test_config_without_diff_ids_is_rejected(self):
        with self.assertRaisesRegex(Exception, "no usable rootfs.diff_ids"):
            self._run(no_diff_ids=True)

    def test_main_writes_the_verified_diff_ids_to_the_file(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("vb2", ROOT / "scripts/verify_bases.py")
        vb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vb)
        ids = ["sha256:" + "a" * 64]
        base = "dhi.io/static:1@sha256:" + "0" * 64
        other = "dhi.io/golang:1@sha256:" + "1" * 64
        seen = {}

        def fake_gate(ref, plats, key, bp, level, basic, allow, diff_ids=None):
            seen[ref] = diff_ids is not None
            if diff_ids is not None:
                diff_ids["linux/amd64"] = ids

        vb.gate_dhi = fake_gate
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "ids.json"
            argv = ["vb", "--dhi-bases", json.dumps([other, base]), "--platforms", "linux/amd64", "--key", str(ROOT / "keys/dhi.pub"), "--expected-key-sha256", "1d02bbccf149283ae6288d96264dcad3fb23ee1911d90324a48eab28e4cb8a5f", "--final-base", base, "--diff-ids-out", str(out), "--hardening", str(Path(d) / "none.yaml")]
            old_argv = sys.argv
            try:
                with unittest.mock.patch.dict(vb.os.environ, {"DHI_USERNAME": "u", "DHI_TOKEN": "t"}), contextlib.redirect_stdout(io.StringIO()):
                    sys.argv = argv
                    self.assertEqual(vb.main(), 0)
                    self.assertTrue(out.exists(), "verify_bases must write the --diff-ids-out file once every gate passed")
                    self.assertEqual(json.loads(out.read_text()), {"linux/amd64": ids})
                    self.assertEqual(seen, {other: False, base: True}, "only the final base's diff_ids may be collected (the other base must be gated without diff_ids)")
                    # a final base that was never gated must fail, not write an empty file
                    out.unlink()
                    sys.argv = argv[:argv.index("--final-base") + 1] + ["dhi.io/static:9@sha256:" + "9" * 64] + argv[argv.index("--final-base") + 2:]
                    self.assertEqual(vb.main(), 1, "a final base that is not among the gated dhi.io bases must fail the gate")
                    self.assertFalse(out.exists(), "no diff-ids file may be written when the gate fails")
            finally:
                sys.argv = old_argv

    def test_main_writes_the_file_and_requires_both_flags(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/verify_bases.py"), "--dhi-bases", "[]", "--platforms", "linux/amd64", "--key", str(ROOT / "keys/dhi.pub"), "--expected-key-sha256", "1d02bbccf149283ae6288d96264dcad3fb23ee1911d90324a48eab28e4cb8a5f", "--final-base", "dhi.io/static:1@sha256:" + "0" * 64], capture_output=True, text=True, env={"DHI_USERNAME": "u", "DHI_TOKEN": "t", "PATH": "/usr/bin"})
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("--final-base and --diff-ids-out go together", r.stdout)


class Coverage(unittest.TestCase):
    def test_every_offline_check_has_a_mutation(self):
        ids = {v[0] for v in MUTATIONS.values()}
        self.assertEqual(ids, {f"C{n:02d}" for n in range(1, 12)}, "every implemented check needs a mutation")


def oci_archive(files: dict[str, tuple[bytes, int]], diff_ids: list[str] | None = None) -> bytes:
    """Minimal single-layer OCI archive for scan_tools tests."""
    import hashlib

    def blob(b):
        return "sha256:" + hashlib.sha256(b).hexdigest()

    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as lt:
        for name, (data, mode) in files.items():
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), mode
            lt.addfile(ti, io.BytesIO(data))
    layer = layer_buf.getvalue()
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "65532:65532"}, **({"rootfs": {"type": "layers", "diff_ids": diff_ids}} if diff_ids is not None else {})}).encode()
    mf = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob(cfg), "size": len(cfg)}, "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": blob(layer), "size": len(layer)}]}).encode()
    idx = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": blob(mf), "size": len(mf)}]}).encode()
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for n, b in (("index.json", idx), ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("blobs/sha256/" + blob(mf)[7:], mf), ("blobs/sha256/" + blob(cfg)[7:], cfg), ("blobs/sha256/" + blob(layer)[7:], layer)):
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    return out.getvalue()


def scan_tools(*args):
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts/scan_tools.py"), *args], capture_output=True, text=True)


class ScanTools(unittest.TestCase):
    def test_fscheck_clean_and_setuid_and_shell(self):
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d) / "ok.tar"
            ok.write_bytes(oci_archive({"usr/local/bin/app": (b"x", 0o555)}))
            self.assertEqual(scan_tools("fscheck", str(ok)).returncode, 0)
            bad = Path(d) / "bad.tar"
            bad.write_bytes(oci_archive({"usr/local/bin/app": (b"x", 0o4755), "bin/sh": (b"x", 0o755)}))
            r = scan_tools("fscheck", str(bad))
            self.assertEqual(r.returncode, 1)
            self.assertIn("usr/local/bin/app: setuid/setgid bit set", r.stdout)
            self.assertIn("/bin/sh: shell or package manager present", r.stdout)

    def test_fscheck_does_not_honour_expired_or_undated_fs_exception(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tar"
            a.write_bytes(oci_archive({"bin/sh": (b"x", 0o755)}))
            for exp, want in (("2026-12-31", 0), ("2026-11-29", 0), ("2026-11-28", 1), (None, 1), ("garbage", 1)):
                h = Path(d) / "h.yaml"
                h.write_text("exceptions:\n  - {rule: 'fs:/bin/sh', reason: r" + (f", expires: {exp}" if exp else "") + "}\n")
                r = scan_tools("fscheck", str(a), "--hardening", str(h), "--today", "2026-11-29")
                self.assertEqual(r.returncode, want, f"{exp}: {r.stdout}")
                if want:
                    self.assertIn("is not honoured", r.stdout)

    def test_digests_reports_manifest_digest(self):
        with tempfile.TemporaryDirectory() as d:
            a = Path(d) / "a.tar"
            a.write_bytes(oci_archive({"x": (b"y", 0o444)}))
            out = json.loads(scan_tools("digests", str(a)).stdout)
            self.assertRegex(out["manifest_digest"], r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(out["architecture"], "amd64")

    def test_expiry_names_cve_and_date(self):
        with tempfile.TemporaryDirectory() as d:
            t, g = Path(d) / "t.yaml", Path(d) / "g.yaml"
            t.write_text("vulnerabilities:\n  - {id: CVE-2026-777, statement: s, expired_at: 2026-01-01}\n")
            g.write_text("ignore:\n  - {vulnerability: CVE-2026-777, reason: r}\n")
            r = scan_tools("expiry", "--trivy", str(t), "--grype", str(g), "--today", "2026-11-29")
            self.assertEqual(r.returncode, 1)
            self.assertIn("CVE-2026-777", r.stdout)
            self.assertIn("2026-01-01", r.stdout)
            self.assertEqual(scan_tools("expiry", "--trivy", str(t), "--grype", str(g), "--today", "2025-12-31").returncode, 0)


class BuildCheck(unittest.TestCase):
    """scan_tools buildcheck: BuildKit's own record of what it fetched, versus what resolve declared and verify-bases gated."""

    B = "dhi.io/golang:1.26-dev@sha256:" + "b" * 64
    SYN = "docker/dockerfile:1@sha256:" + "5" * 64
    URL = "https://example.com/tool.tar.gz"
    GIT = "https://github.com/traefik/whoami.git"
    COMMIT = "c" * 40
    BASE_IDS = ["sha256:" + "d" * 64]
    ADDS = [{"kind": "http", "url": URL, "sha256": "e" * 64}, {"kind": "git", "url": GIT, "commit": COMMIT}]

    def mats(self):
        return [
            {"uri": "pkg:docker/docker/dockerfile@1?digest=sha256:" + "5" * 64, "digest": {"sha256": "5" * 64}},
            {"uri": "pkg:docker/dhi.io/golang@1.26-dev?digest=sha256:" + "b" * 64 + "&platform=linux%2Famd64", "digest": {"sha256": "b" * 64}},
            {"uri": self.URL, "digest": {"sha256": "e" * 64}},
            {"uri": self.GIT + "#" + self.COMMIT, "digest": {"sha1": self.COMMIT}},
        ]

    def run_check(self, mutate=None, ids=None, prov_key="materials", meta_mut=None, adds=None, base_ids=None):
        with tempfile.TemporaryDirectory() as d:
            tar = Path(d) / "i.tar"
            tar.write_bytes(oci_archive({"x": (b"y", 0o444)}, diff_ids=ids if ids is not None else self.BASE_IDS + ["sha256:" + "f" * 64]))
            with tarfile.open(tar) as tf:
                top = json.load(tf.extractfile("index.json"))["manifests"][0]["digest"]
            mats = self.mats()
            if mutate:
                mutate(mats)
            meta = {"containerimage.digest": top, "buildx.build.provenance": {prov_key: mats}}
            if meta_mut:
                meta_mut(meta, top)
            m = Path(d) / "m.json"
            m.write_text(json.dumps(meta))
            return scan_tools("buildcheck", "--metadata", str(m), "--archive", str(tar), "--platform", "linux/amd64", "--bases", json.dumps([{"ref": self.B}]), "--syntax", self.SYN, "--remote-adds", json.dumps(self.ADDS if adds is None else adds), "--final-diff-ids", json.dumps({"linux/amd64": base_ids or self.BASE_IDS}))

    def red(self, r, fragment):
        self.assertEqual(r.returncode, 1, f"buildcheck passed but must fail with {fragment!r}: {r.stdout}{r.stderr}")
        self.assertIn("::error::buildcheck:", r.stdout)
        self.assertIn(fragment, r.stdout)

    def test_happy_path_is_green(self):
        r = self.run_check()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_slsa_v1_resolved_dependencies_shape_is_read(self):
        with tempfile.TemporaryDirectory():
            r = self.run_check(prov_key="resolvedDependencies", meta_mut=lambda m, top: m.__setitem__("buildx.build.provenance", {"buildDefinition": {"resolvedDependencies": m["buildx.build.provenance"]["resolvedDependencies"]}}))
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_unknown_image_digest_material_is_red(self):
        self.red(self.run_check(lambda ms: ms.append({"uri": "pkg:docker/busybox@1.37?platform=linux%2Famd64", "digest": {"sha256": "9" * 64}})), "image material pkg:docker/busybox@1.37")

    def test_in_file_frontend_that_is_not_the_pinned_syntax_is_red(self):
        self.red(self.run_check(lambda ms: ms.__setitem__(0, {"uri": "pkg:docker/evil/frontend@1", "digest": {"sha256": "9" * 64}})), "image material pkg:docker/evil/frontend@1")

    def test_undeclared_http_material_is_red(self):
        self.red(self.run_check(lambda ms: ms.append({"uri": "https://evil.example/x.tgz", "digest": {"sha256": "e" * 64}})), "http material https://evil.example/x.tgz")

    def test_http_material_with_other_content_is_red(self):
        self.red(self.run_check(lambda ms: ms.__setitem__(2, {"uri": self.URL, "digest": {"sha256": "0" * 64}})), "http material " + self.URL)

    def test_git_commit_mismatch_is_red(self):
        self.red(self.run_check(lambda ms: ms.__setitem__(3, {"uri": self.GIT + "#" + "1" * 40, "digest": {"sha1": "1" * 40}})), "git material")

    def test_git_fragment_naming_a_different_ref_is_red(self):
        self.red(self.run_check(lambda ms: ms.__setitem__(3, {"uri": self.GIT + "#main", "digest": {"sha1": self.COMMIT}})), "git material")

    def test_unknown_uri_scheme_is_red(self):
        self.red(self.run_check(lambda ms: ms.append({"uri": "file:///etc/passwd", "digest": {"sha256": "e" * 64}})), "not a recognised image, http or git source")

    def test_unexpected_digest_shape_is_red(self):
        self.red(self.run_check(lambda ms: ms.append({"uri": self.URL, "digest": {"sha512": "e" * 128}})), "not a recognised image, http or git source")

    def test_missing_provenance_fails_closed(self):
        self.red(self.run_check(meta_mut=lambda m, top: m.pop("buildx.build.provenance")), "no buildx.build.provenance materials list")

    def test_non_list_materials_fail_closed(self):
        self.red(self.run_check(meta_mut=lambda m, top: m["buildx.build.provenance"].__setitem__("materials", {"a": 1})), "no buildx.build.provenance materials list")

    def test_containerimage_digest_mismatch_is_red(self):
        self.red(self.run_check(meta_mut=lambda m, top: m.__setitem__("containerimage.digest", "sha256:" + "0" * 64)), "containerimage.digest")

    def test_final_image_not_built_on_the_gated_base_is_red(self):
        """Built on the -dev base: its first layer differs from the verified final base's."""
        self.red(self.run_check(ids=["sha256:" + "9" * 64, "sha256:" + "f" * 64]), "rootfs.diff_ids do not start with the verified final base's")

    def test_image_sharing_only_the_first_base_layer_is_red(self):
        two = ["sha256:" + "d" * 64, "sha256:" + "e" * 64]
        self.red(self.run_check(ids=[two[0], "sha256:" + "9" * 64, "sha256:" + "f" * 64], base_ids=two), "rootfs.diff_ids do not start with the verified final base's 2 layers")
        self.assertEqual(self.run_check(ids=two + ["sha256:" + "f" * 64], base_ids=two).returncode, 0, "an image whose layers start with all of the base's layers is green")

    def test_image_shorter_than_the_base_prefix_is_red(self):
        self.red(self.run_check(ids=[]), "rootfs.diff_ids do not start with")

    def test_image_equal_to_the_base_is_green(self):
        self.assertEqual(self.run_check(ids=self.BASE_IDS).returncode, 0)

    def test_missing_platform_in_verified_diff_ids_is_red(self):
        with tempfile.TemporaryDirectory() as d:
            tar = Path(d) / "i.tar"
            tar.write_bytes(oci_archive({"x": (b"y", 0o444)}, diff_ids=self.BASE_IDS))
            with tarfile.open(tar) as tf:
                top = json.load(tf.extractfile("index.json"))["manifests"][0]["digest"]
            m = Path(d) / "m.json"
            m.write_text(json.dumps({"containerimage.digest": top, "buildx.build.provenance": {"materials": self.mats()}}))
            r = scan_tools("buildcheck", "--metadata", str(m), "--archive", str(tar), "--platform", "linux/arm64", "--bases", json.dumps([{"ref": self.B}]), "--syntax", self.SYN, "--remote-adds", json.dumps(self.ADDS), "--final-diff-ids", json.dumps({"linux/amd64": self.BASE_IDS}))
            self.red(r, "no verified diff_ids for linux/arm64")

    def test_unreadable_metadata_is_a_clean_failure(self):
        r = scan_tools("buildcheck", "--metadata", "/nonexistent/m.json", "--archive", "x", "--platform", "p", "--bases", "[]", "--syntax", self.SYN, "--remote-adds", "[]", "--final-diff-ids", "{}")
        self.red(r, "cannot read build metadata")


if __name__ == "__main__":
    unittest.main()
