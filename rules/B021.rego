# SPDX-License-Identifier: Apache-2.0
# Ruff rule B021 (flake8-bugbear): f string docstring
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b021

import rego.v1

metadata := {
	"id": "RUFF-B021",
	"name": "f string docstring",
	"description": "f-string used as docstring. Python will interpret this as a joined string, rather than a docstring.",
	"help_uri": "https://docs.astral.sh/ruff/rules/f-string-docstring/",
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
	"ruff_code": "B021",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "f-string-docstring",
	"ruff_since": "v0.0.116",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
