# SPDX-License-Identifier: Apache-2.0
# Ruff rule FA100 (flake8-future-annotations): future rewritable type annotation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fa100

import rego.v1

metadata := {
	"id": "RUFF-FA100",
	"name": "future rewritable type annotation",
	"description": "Add `from __future__ import annotations` to simplify `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/future-rewritable-type-annotation/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-future-annotations", "fa"],
	"ruff_code": "FA100",
	"ruff_linter": "flake8-future-annotations",
	"ruff_name": "future-rewritable-type-annotation",
	"ruff_since": "v0.0.269",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Only fires with project settings ruff reads from its config; with ruff's
# defaults it reports nothing.
# Run ruff itself for this check.
findings := set()
