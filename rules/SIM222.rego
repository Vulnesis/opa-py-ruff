# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM222 (flake8-simplify): expr or true
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim222

import rego.v1

metadata := {
	"id": "RUFF-SIM222",
	"name": "expr or true",
	"description": "Use `<value>` instead of `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/expr-or-true/",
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
	"ruff_code": "SIM222",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "expr-or-true",
	"ruff_since": "v0.0.208",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs import or type resolution (which object a name refers to).
# Run ruff itself for this check.
findings := set()
