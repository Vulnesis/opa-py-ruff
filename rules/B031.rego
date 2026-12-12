# SPDX-License-Identifier: Apache-2.0
# Ruff rule B031 (flake8-bugbear): reuse of groupby generator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b031

import rego.v1

metadata := {
	"id": "RUFF-B031",
	"name": "reuse of groupby generator",
	"description": "Using the generator returned from `itertools.groupby()` more than once will do nothing on the second usage",
	"help_uri": "https://docs.astral.sh/ruff/rules/reuse-of-groupby-generator/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bugbear", "b"],
	"ruff_code": "B031",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "reuse-of-groupby-generator",
	"ruff_since": "v0.0.260",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Needs name bindings and scopes (what is defined, used or reassigned
# where), which a line pattern cannot see.
# Run ruff itself for this check.
findings := set()
