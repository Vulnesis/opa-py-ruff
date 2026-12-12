# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB116 (refurb): f string number format
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb116

import rego.v1

metadata := {
	"id": "RUFF-FURB116",
	"name": "f string number format",
	"description": "Replace `<value>` call with `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/f-string-number-format/",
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
	"ruff_code": "FURB116",
	"ruff_linter": "refurb",
	"ruff_name": "f-string-number-format",
	"ruff_since": "0.13.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern matched something other than what the ruff rule checks,
# and no faithful line pattern exists.
# Run ruff itself for this check.
findings := set()
