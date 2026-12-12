# SPDX-License-Identifier: Apache-2.0
# Ruff rule B027 (flake8-bugbear): empty method without abstract decorator
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b027

import rego.v1

metadata := {
	"id": "RUFF-B027",
	"name": "empty method without abstract decorator",
	"description": "`<value>` is an empty method in an abstract base class, but has no abstract decorator",
	"help_uri": "https://docs.astral.sh/ruff/rules/empty-method-without-abstract-decorator/",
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
	"ruff_code": "B027",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "empty-method-without-abstract-decorator",
	"ruff_since": "v0.0.118",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
