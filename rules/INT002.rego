# SPDX-License-Identifier: Apache-2.0
# Ruff rule INT002 (flake8-gettext): format in get text func call
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_int002

import rego.v1

metadata := {
	"id": "RUFF-INT002",
	"name": "format in get text func call",
	"description": "`format` method in plural argument is resolved before function call",
	"help_uri": "https://docs.astral.sh/ruff/rules/format-in-get-text-func-call/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-gettext", "int"],
	"ruff_code": "INT002",
	"ruff_linter": "flake8-gettext",
	"ruff_name": "format-in-get-text-func-call",
	"ruff_since": "v0.0.260",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
