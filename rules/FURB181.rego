# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB181 (refurb): hashlib digest hex
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb181

import rego.v1

metadata := {
	"id": "RUFF-FURB181",
	"name": "hashlib digest hex",
	"description": "Use of hashlib's `.digest().hex()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/hashlib-digest-hex/",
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
	"ruff_code": "FURB181",
	"ruff_linter": "refurb",
	"ruff_name": "hashlib-digest-hex",
	"ruff_since": "0.5.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
