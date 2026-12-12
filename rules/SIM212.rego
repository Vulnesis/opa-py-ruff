# SPDX-License-Identifier: Apache-2.0
# Ruff rule SIM212 (flake8-simplify): if expr with twisted arms
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_sim212

import rego.v1

metadata := {
	"id": "RUFF-SIM212",
	"name": "if expr with twisted arms",
	"description": "Use `<value> if <value> else <value>` instead of `<value> if not <value> else <value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/if-expr-with-twisted-arms/",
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
	"ruff_code": "SIM212",
	"ruff_linter": "flake8-simplify",
	"ruff_name": "if-expr-with-twisted-arms",
	"ruff_since": "v0.0.214",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
