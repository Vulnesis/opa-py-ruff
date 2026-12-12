# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM105 (flake8-simplify): suppressible exception
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim105

import rego.v1

metadata := {
	"id": "RUFF-SIM105",
	"name": "suppressible exception",
	"description": "Use `contextlib.suppress(<value>)` instead of `try`-`except`-`pass`",
	"help_uri": "https://docs.astral.sh/ruff/rules/suppressible-exception/",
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
	"ruff_code": "SIM105",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "suppressible-exception",
	"ruff_since": "v0.0.211",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
