# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW2101 (Pylint): useless with lock
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw2101

import rego.v1

metadata := {
	"id": "RUFF-PLW2101",
	"name": "useless with lock",
	"description": "Threading lock directly created in `with` statement has no effect",
	"help_uri": "https://docs.astral.sh/ruff/rules/useless-with-lock/",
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
	"ruff_code": "PLW2101",
	"ruff_linter": "Pylint",
	"ruff_name": "useless-with-lock",
	"ruff_since": "0.5.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
