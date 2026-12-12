# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB145 (refurb): slice copy
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb145

import rego.v1

metadata := {
	"id": "RUFF-FURB145",
	"name": "slice copy",
	"description": "Prefer `copy` method over slicing",
	"help_uri": "https://docs.astral.sh/ruff/rules/slice-copy/",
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
	"ruff_code": "FURB145",
	"ruff_linter": "refurb",
	"ruff_name": "slice-copy",
	"ruff_since": "v0.0.290",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
