# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR1714 (Pylint): repeated equality comparison
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr1714

import rego.v1

metadata := {
	"id": "RUFF-PLR1714",
	"name": "repeated equality comparison",
	"description": "Consider merging multiple comparisons: `<value>`. Use a `set` if the elements are hashable.",
	"help_uri": "https://docs.astral.sh/ruff/rules/repeated-equality-comparison/",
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
	"ruff_code": "PLR1714",
	"ruff_linter": "Pylint",
	"ruff_name": "repeated-equality-comparison",
	"ruff_since": "v0.0.279",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
