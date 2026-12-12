# SPDX-License-Identifier: Apache-2.0
# Ruff rule B024 (flake8-bugbear): abstract base class without abstract method
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b024

import rego.v1

metadata := {
	"id": "RUFF-B024",
	"name": "abstract base class without abstract method",
	"description": "`<value>` is an abstract base class, but it has no abstract methods or properties",
	"help_uri": "https://docs.astral.sh/ruff/rules/abstract-base-class-without-abstract-method/",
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
	"ruff_code": "B024",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "abstract-base-class-without-abstract-method",
	"ruff_since": "v0.0.118",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
