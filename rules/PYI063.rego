# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI063 (flake8-pyi): pep484 style positional only parameter
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi063

import rego.v1

metadata := {
	"id": "RUFF-PYI063",
	"name": "pep484 style positional only parameter",
	"description": "Use PEP 570 syntax for positional-only parameters",
	"help_uri": "https://docs.astral.sh/ruff/rules/pep484-style-positional-only-parameter/",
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
	"ruff_code": "PYI063",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "pep484-style-positional-only-parameter",
	"ruff_since": "0.8.0",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
