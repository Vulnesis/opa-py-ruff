# SPDX-License-Identifier: Apache-2.0
# Ruff rule S110 (flake8-bandit): try except pass
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s110

import rego.v1

metadata := {
	"id": "RUFF-S110",
	"name": "try except pass",
	"description": "`try`-`except`-`pass` detected, consider logging the exception",
	"help_uri": "https://docs.astral.sh/ruff/rules/try-except-pass/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [390],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S110",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "try-except-pass",
	"ruff_since": "v0.0.237",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
