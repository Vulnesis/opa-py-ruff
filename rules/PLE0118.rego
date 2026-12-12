# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0118 (Pylint): load before global declaration
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0118

import rego.v1

metadata := {
	"id": "RUFF-PLE0118",
	"name": "load before global declaration",
	"description": "Name `<value>` is used prior to global declaration on <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/load-before-global-declaration/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "ple"],
	"ruff_code": "PLE0118",
	"ruff_linter": "Pylint",
	"ruff_name": "load-before-global-declaration",
	"ruff_since": "v0.0.174",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
