# SPDX-License-Identifier: Apache-2.0
# Ruff rule B032 (flake8-bugbear): unintentional type annotation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b032

import rego.v1

metadata := {
	"id": "RUFF-B032",
	"name": "unintentional type annotation",
	"description": "Possible unintentional type annotation (using `:`). Did you mean to assign (using `=`)?",
	"help_uri": "https://docs.astral.sh/ruff/rules/unintentional-type-annotation/",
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
	"ruff_code": "B032",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "unintentional-type-annotation",
	"ruff_since": "v0.0.250",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
