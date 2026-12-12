# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR5501 (Pylint): collapsible else if
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr5501

import rego.v1

metadata := {
	"id": "RUFF-PLR5501",
	"name": "collapsible else if",
	"description": "Use `elif` instead of `else` then `if`, to reduce indentation",
	"help_uri": "https://docs.astral.sh/ruff/rules/collapsible-else-if/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plr"],
	"ruff_code": "PLR5501",
	"ruff_linter": "Pylint",
	"ruff_name": "collapsible-else-if",
	"ruff_since": "v0.0.253",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
