# SPDX-License-Identifier: Apache-2.0
# Ruff rule I002 (isort): missing required import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_i002

import rego.v1

metadata := {
	"id": "RUFF-I002",
	"name": "missing required import",
	"description": "Missing required import: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-required-import/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "isort", "i"],
	"ruff_code": "I002",
	"ruff_linter": "isort",
	"ruff_name": "missing-required-import",
	"ruff_since": "v0.0.218",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Only fires with project settings ruff reads from its config; with ruff's
# defaults it reports nothing.
# Run ruff itself for this check.
findings := set()
