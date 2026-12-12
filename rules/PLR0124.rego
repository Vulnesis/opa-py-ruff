# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR0124 (Pylint): comparison with itself
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr0124

import rego.v1

metadata := {
	"id": "RUFF-PLR0124",
	"name": "comparison with itself",
	"description": "Name compared with itself, consider replacing `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/comparison-with-itself/",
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
	"ruff_code": "PLR0124",
	"ruff_linter": "Pylint",
	"ruff_name": "comparison-with-itself",
	"ruff_since": "v0.0.273",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
