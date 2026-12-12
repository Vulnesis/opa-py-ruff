# SPDX-License-Identifier: Apache-2.0
# Ruff rule B019 (flake8-bugbear): cached instance method
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_b019

import rego.v1

metadata := {
	"id": "RUFF-B019",
	"name": "cached instance method",
	"description": "Use of `functools.lru_cache` or `functools.cache` on methods can lead to memory leaks",
	"help_uri": "https://docs.astral.sh/ruff/rules/cached-instance-method/",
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
	"ruff_code": "B019",
	"ruff_linter": "flake8-bugbear",
	"ruff_name": "cached-instance-method",
	"ruff_since": "v0.0.114",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
