# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI062 (flake8-pyi): duplicate literal member
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi062

import rego.v1

metadata := {
	"id": "RUFF-PYI062",
	"name": "duplicate literal member",
	"description": "Duplicate literal member `{}`",
	"help_uri": "https://docs.astral.sh/ruff/rules/duplicate-literal-member/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-pyi", "pyi"],
	"ruff_code": "PYI062",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "duplicate-literal-member",
	"ruff_since": "0.6.0",
	"ruff_fix": "Always",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
