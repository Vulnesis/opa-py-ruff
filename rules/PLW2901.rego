# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW2901 (Pylint): redefined loop name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw2901

import rego.v1

metadata := {
	"id": "RUFF-PLW2901",
	"name": "redefined loop name",
	"description": "Outer <value> variable `<value>` overwritten by inner <value> target",
	"help_uri": "https://docs.astral.sh/ruff/rules/redefined-loop-name/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW2901",
	"ruff_linter": "Pylint",
	"ruff_name": "redefined-loop-name",
	"ruff_since": "v0.0.252",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
