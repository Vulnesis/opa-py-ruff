# SPDX-License-Identifier: Apache-2.0
# Ruff rule PERF402 (Perflint): manual list copy
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_perf402

import rego.v1

metadata := {
	"id": "RUFF-PERF402",
	"name": "manual list copy",
	"description": "Use `list` or `list.copy` to create a copy of a list",
	"help_uri": "https://docs.astral.sh/ruff/rules/manual-list-copy/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "perflint", "perf"],
	"ruff_code": "PERF402",
	"ruff_linter": "Perflint",
	"ruff_name": "manual-list-copy",
	"ruff_since": "v0.0.276",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
