# SPDX-License-Identifier: Apache-2.0
# Ruff rule EXE005 (flake8-executable): shebang not first line
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_exe005

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-EXE005",
	"name": "shebang not first line",
	"description": "Shebang should be at the beginning of the file",
	"help_uri": "https://docs.astral.sh/ruff/rules/shebang-not-first-line/",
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
	"ruff_code": "EXE005",
	"ruff_linter": "flake8-executable",
	"ruff_name": "shebang-not-first-line",
	"ruff_since": "v0.0.229",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^#!`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	i >= 1
	regex.match(`^#!`, line)
	not i in masked
	finding := {
		"rule_id": metadata.id,
		"message": "Shebang is not the first line",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
