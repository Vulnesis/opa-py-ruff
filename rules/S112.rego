# SPDX-License-Identifier: Apache-2.0
# Ruff rule S112 (flake8-bandit): try except continue
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s112

import rego.v1

metadata := {
	"id": "RUFF-S112",
	"name": "try except continue",
	"description": "`try`-`except`-`continue` detected, consider logging the exception",
	"help_uri": "https://docs.astral.sh/ruff/rules/try-except-continue/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S112",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "try-except-continue",
	"ruff_since": "v0.0.245",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
