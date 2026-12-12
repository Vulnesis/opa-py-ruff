# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM116 (flake8-simplify): if else block instead of dict lookup
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim116

import rego.v1

metadata := {
	"id": "RUFF-SIM116",
	"name": "if else block instead of dict lookup",
	"description": "Use a dictionary instead of consecutive `if` statements",
	"help_uri": "https://docs.astral.sh/ruff/rules/if-else-block-instead-of-dict-lookup/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-simplify", "sim"],
	"ruff_code": "SIM116",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "if-else-block-instead-of-dict-lookup",
	"ruff_since": "v0.0.250",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
