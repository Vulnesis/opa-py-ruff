# SPDX-License-Identifier: Apache-2.0
# Ruff rule PYI007 (flake8-pyi): unrecognized platform check
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_pyi007

import rego.v1

metadata := {
	"id": "RUFF-PYI007",
	"name": "unrecognized platform check",
	"description": "Unrecognized `sys.platform` check",
	"help_uri": "https://docs.astral.sh/ruff/rules/unrecognized-platform-check/",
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
	"ruff_code": "PYI007",
	"ruff_linter": "flake8-pyi",
	"ruff_name": "unrecognized-platform-check",
	"ruff_since": "v0.0.246",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Applies to .pyi stub files, which this pack does not scan, or to typing
# constructs it cannot read from text.
# Run ruff itself for this check.
findings := set()
