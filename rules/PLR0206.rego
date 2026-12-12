# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR0206 (Pylint): property with parameters
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr0206

import rego.v1

metadata := {
	"id": "RUFF-PLR0206",
	"name": "property with parameters",
	"description": "Cannot have defined parameters for properties",
	"help_uri": "https://docs.astral.sh/ruff/rules/property-with-parameters/",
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
	"ruff_code": "PLR0206",
	"ruff_linter": "Pylint",
	"ruff_name": "property-with-parameters",
	"ruff_since": "v0.0.153",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
