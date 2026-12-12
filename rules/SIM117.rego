# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM117 (flake8-simplify): multiple with statements
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim117

import rego.v1

metadata := {
	"id": "RUFF-SIM117",
	"name": "multiple with statements",
	"description": "Use a single `with` statement with multiple contexts instead of nested `with` statements",
	"help_uri": "https://docs.astral.sh/ruff/rules/multiple-with-statements/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-simplify", "sim"],
	"ruff_code": "SIM117",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "multiple-with-statements",
	"ruff_since": "v0.0.211",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
