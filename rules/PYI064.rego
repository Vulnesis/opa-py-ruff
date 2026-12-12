# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI064 (flake8-pyi): redundant final literal
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi064

import rego.v1

metadata := {
	"id": "RUFF-PYI064",
	"name": "redundant final literal",
	"description": "`Final[Literal[<value>]]` can be replaced with a bare `Final`",
	"help_uri": "https://docs.astral.sh/ruff/rules/redundant-final-literal/",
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
	"ruff_code": "PYI064",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "redundant-final-literal",
	"ruff_since": "0.8.0",
	"ruff_fix": "Sometimes",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
