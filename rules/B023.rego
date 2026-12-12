# SPDX-License-Identifier: Apache-2.0
# Ruff rule B023 (flake8-bugbear): function uses loop variable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b023

import rego.v1

metadata := {
	"id": "RUFF-B023",
	"name": "function uses loop variable",
	"description": "Function definition does not bind loop variable `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/function-uses-loop-variable/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B023",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "function-uses-loop-variable",
	"ruff_since": "v0.0.139",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
