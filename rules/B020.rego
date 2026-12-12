# SPDX-License-Identifier: Apache-2.0
# Ruff rule B020 (flake8-bugbear): loop variable overrides iterator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b020

import rego.v1

metadata := {
	"id": "RUFF-B020",
	"name": "loop variable overrides iterator",
	"description": "Loop control variable `<value>` overrides iterable it iterates",
	"help_uri": "https://docs.astral.sh/ruff/rules/loop-variable-overrides-iterator/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B020",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "loop-variable-overrides-iterator",
	"ruff_since": "v0.0.121",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
