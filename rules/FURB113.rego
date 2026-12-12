# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB113 (refurb): repeated append
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb113

import rego.v1

metadata := {
	"id": "RUFF-FURB113",
	"name": "repeated append",
	"description": "Use `<value>` instead of repeatedly calling `<value>.append()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/repeated-append/",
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
	"ruff_code": "FURB113",
	"ruff_linter": "refurb",
	"ruff_name": "repeated-append",
	"ruff_since": "v0.0.287",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
