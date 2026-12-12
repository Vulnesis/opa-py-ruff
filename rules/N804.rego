# SPDX-License-Identifier: Apache-2.0
# Ruff rule N804 (pep8-naming): invalid first argument name for class method
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n804

import rego.v1

metadata := {
	"id": "RUFF-N804",
	"name": "invalid first argument name for class method",
	"description": "First argument of a class method should be named `cls`",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-first-argument-name-for-class-method/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N804",
	"ruff_linter": "pep8-naming",
	"ruff_name": "invalid-first-argument-name-for-class-method",
	"ruff_since": "v0.0.77",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
