# SPDX-License-Identifier: Apache-2.0
# Ruff rule TRY400 (tryceratops): error instead of exception
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_try400

import rego.v1

metadata := {
	"id": "RUFF-TRY400",
	"name": "error instead of exception",
	"description": "Use `logging.exception` instead of `logging.error`",
	"help_uri": "https://docs.astral.sh/ruff/rules/error-instead-of-exception/",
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
	"ruff_code": "TRY400",
	"ruff_linter": "tryceratops",
	"ruff_name": "error-instead-of-exception",
	"ruff_since": "v0.0.236",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# The old pattern spanned several lines or used regex syntax RE2 does not
# support, so it could never match.
# Run ruff itself for this check.
findings := set()
