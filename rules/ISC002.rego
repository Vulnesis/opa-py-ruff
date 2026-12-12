# SPDX-License-Identifier: Apache-2.0
# Ruff rule ISC002 (flake8-implicit-str-concat): multi line implicit string concatenation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_isc002

import rego.v1

metadata := {
	"id": "RUFF-ISC002",
	"name": "multi line implicit string concatenation",
	"description": "Implicitly concatenated string literals over multiple lines",
	"help_uri": "https://docs.astral.sh/ruff/rules/multi-line-implicit-string-concatenation/",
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
	"ruff_code": "ISC002",
	"ruff_linter": "flake8-implicit-str-concat",
	"ruff_name": "multi-line-implicit-string-concatenation",
	"ruff_since": "v0.0.201",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
