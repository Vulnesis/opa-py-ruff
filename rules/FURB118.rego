# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB118 (refurb): reimplemented operator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb118

import rego.v1

metadata := {
	"id": "RUFF-FURB118",
	"name": "reimplemented operator",
	"description": "Use `operator.<value>` instead of defining a <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/reimplemented-operator/",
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
	"ruff_code": "FURB118",
	"ruff_linter": "refurb",
	"ruff_name": "reimplemented-operator",
	"ruff_since": "v0.1.9",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
