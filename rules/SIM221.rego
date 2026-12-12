# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM221 (flake8-simplify): expr or not expr
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim221

import rego.v1

metadata := {
	"id": "RUFF-SIM221",
	"name": "expr or not expr",
	"description": "Use `True` instead of `<value> or not <value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/expr-or-not-expr/",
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
	"ruff_code": "SIM221",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "expr-or-not-expr",
	"ruff_since": "v0.0.211",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
