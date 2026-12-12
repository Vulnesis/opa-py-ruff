# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF100 (Ruff-specific rules): unused noqa
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf100

import rego.v1

metadata := {
	"id": "RUFF-RUF100",
	"name": "unused noqa",
	"description": "Unused {}",
	"help_uri": "https://docs.astral.sh/ruff/rules/unused-noqa/",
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
	"ruff_code": "RUF100",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "unused-noqa",
	"ruff_since": "v0.0.155",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Depends on ruff's own diagnostics and noqa bookkeeping.
# Run ruff itself for this check.
findings := set()
