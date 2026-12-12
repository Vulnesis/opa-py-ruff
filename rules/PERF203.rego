# SPDX-License-Identifier: Apache-2.0
# Ruff rule PERF203 (Perflint): try except in loop
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_perf203

import rego.v1

metadata := {
	"id": "RUFF-PERF203",
	"name": "try except in loop",
	"description": "`try`-`except` within a loop incurs performance overhead",
	"help_uri": "https://docs.astral.sh/ruff/rules/try-except-in-loop/",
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
	"ruff_code": "PERF203",
	"ruff_linter": "Perflint",
	"ruff_name": "try-except-in-loop",
	"ruff_since": "v0.0.276",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
