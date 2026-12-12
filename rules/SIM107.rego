# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM107 (flake8-simplify): return in try except finally
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim107

import rego.v1

metadata := {
	"id": "RUFF-SIM107",
	"name": "return in try except finally",
	"description": "Don't use `return` in `try`-`except` and `finally`",
	"help_uri": "https://docs.astral.sh/ruff/rules/return-in-try-except-finally/",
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
	"ruff_code": "SIM107",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "return-in-try-except-finally",
	"ruff_since": "v0.0.211",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
