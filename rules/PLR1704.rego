# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR1704 (Pylint): redefined argument from local
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr1704

import rego.v1

metadata := {
	"id": "RUFF-PLR1704",
	"name": "redefined argument from local",
	"description": "Redefining argument with the local name `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/redefined-argument-from-local/",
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
	"ruff_code": "PLR1704",
	"ruff_linter": "Pylint",
	"ruff_name": "redefined-argument-from-local",
	"ruff_since": "0.5.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
