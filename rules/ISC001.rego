# SPDX-License-Identifier: Apache-2.0
# Ruff rule ISC001 (flake8-implicit-str-concat): single line implicit string concatenation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_isc001

import rego.v1

metadata := {
	"id": "RUFF-ISC001",
	"name": "single line implicit string concatenation",
	"description": "Implicitly concatenated string literals on one line",
	"help_uri": "https://docs.astral.sh/ruff/rules/single-line-implicit-string-concatenation/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-implicit-str-concat", "isc"],
	"ruff_code": "ISC001",
	"ruff_linter": "flake8-implicit-str-concat",
	"ruff_name": "single-line-implicit-string-concatenation",
	"ruff_since": "v0.0.201",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs string-literal analysis (escapes, implicit concatenation, character
# tables) beyond a line pattern.
# Run ruff itself for this check.
findings := set()
