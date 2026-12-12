# SPDX-License-Identifier: Apache-2.0
# Ruff rule EXE002 (flake8-executable): shebang missing executable file
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_exe002

import rego.v1

metadata := {
	"id": "RUFF-EXE002",
	"name": "shebang missing executable file",
	"description": "The file is executable but no shebang is present",
	"help_uri": "https://docs.astral.sh/ruff/rules/shebang-missing-executable-file/",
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
	"ruff_code": "EXE002",
	"ruff_linter": "flake8-executable",
	"ruff_name": "shebang-missing-executable-file",
	"ruff_since": "v0.0.233",
	"ruff_fix": "None",
}

# RETIRED: a line pattern cannot implement this rule without reporting
# code that ruff does not flag.
# Depends on the file's executable bit, which the scan input does not carry.
# Run ruff itself for this check.
findings := set()
