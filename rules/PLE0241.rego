# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLE0241 (Pylint): duplicate bases
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ple0241

import rego.v1

metadata := {
	"id": "RUFF-PLE0241",
	"name": "duplicate bases",
	"description": "Duplicate base `<value>` for class `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/duplicate-bases/",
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
	"ruff_code": "PLE0241",
	"ruff_linter": "Pylint",
	"ruff_name": "duplicate-bases",
	"ruff_since": "v0.0.269",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
