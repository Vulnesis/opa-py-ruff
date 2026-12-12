# SPDX-License-Identifier: Apache-2.0
# Ruff rule EXE001 (flake8-executable): shebang not executable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_exe001

import rego.v1

metadata := {
	"id": "RUFF-EXE001",
	"name": "shebang not executable",
	"description": "Shebang is present but file is not executable",
	"help_uri": "https://docs.astral.sh/ruff/rules/shebang-not-executable/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-executable", "exe"],
	"ruff_code": "EXE001",
	"ruff_linter": "flake8-executable",
	"ruff_name": "shebang-not-executable",
	"ruff_since": "v0.0.233",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Depends on the file's executable bit, which the scan input does not carry.
# Run ruff itself for this check.
findings := set()
