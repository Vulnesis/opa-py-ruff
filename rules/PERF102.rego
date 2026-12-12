# SPDX-License-Identifier: Apache-2.0
# Ruff rule PERF102 (Perflint): incorrect dict iterator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_perf102

import rego.v1

metadata := {
	"id": "RUFF-PERF102",
	"name": "incorrect dict iterator",
	"description": "When using only the <value> of a dict use the `<value>()` method",
	"help_uri": "https://docs.astral.sh/ruff/rules/incorrect-dict-iterator/",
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
	"ruff_code": "PERF102",
	"ruff_linter": "Perflint",
	"ruff_name": "incorrect-dict-iterator",
	"ruff_since": "v0.0.273",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
