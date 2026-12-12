# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF012 (Ruff-specific rules): mutable class default
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf012

import rego.v1

metadata := {
	"id": "RUFF-RUF012",
	"name": "mutable class default",
	"description": "Mutable default value for class attribute",
	"help_uri": "https://docs.astral.sh/ruff/rules/mutable-class-default/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "ruff-specific-rules", "ruf"],
	"ruff_code": "RUF012",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "mutable-class-default",
	"ruff_since": "v0.0.273",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
