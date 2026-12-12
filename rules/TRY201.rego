# SPDX-License-Identifier: Apache-2.0
# Ruff rule TRY201 (tryceratops): verbose raise
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_try201

import rego.v1

metadata := {
	"id": "RUFF-TRY201",
	"name": "verbose raise",
	"description": "Use `raise` without specifying exception name",
	"help_uri": "https://docs.astral.sh/ruff/rules/verbose-raise/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "tryceratops", "try"],
	"ruff_code": "TRY201",
	"ruff_linter": "tryceratops",
	"ruff_name": "verbose-raise",
	"ruff_since": "v0.0.231",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
