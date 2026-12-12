# SPDX-License-Identifier: Apache-2.0
# Ruff rule FURB164 (refurb): unnecessary from float
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_furb164

import rego.v1

metadata := {
	"id": "RUFF-FURB164",
	"name": "unnecessary from float",
	"description": "Verbose method `<value>` in `<value>` construction",
	"help_uri": "https://docs.astral.sh/ruff/rules/unnecessary-from-float/",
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
	"ruff_code": "FURB164",
	"ruff_linter": "refurb",
	"ruff_name": "unnecessary-from-float",
	"ruff_since": "v0.3.5",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
