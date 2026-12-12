# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB177 (refurb): implicit cwd
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb177

import rego.v1

metadata := {
	"id": "RUFF-FURB177",
	"name": "implicit cwd",
	"description": "Prefer `Path.cwd()` over `Path().resolve()` for current-directory lookups",
	"help_uri": "https://docs.astral.sh/ruff/rules/implicit-cwd/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "refurb", "furb"],
	"ruff_code": "FURB177",
	"ruff_linter": "refurb",
	"ruff_name": "implicit-cwd",
	"ruff_since": "0.5.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
