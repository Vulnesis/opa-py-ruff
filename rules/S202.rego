# SPDX-License-Identifier: Apache-2.0
# Ruff rule S202 (flake8-bandit): tarfile unsafe members
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s202

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S202",
	"name": "tarfile unsafe members",
	"description": "Uses of `tarfile.extractall()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/tarfile-unsafe-members/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S202",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "tarfile-unsafe-members",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`\btarfile\b`, content)
	regex.match(`(?m)\.extractall\s*\(([^()]|\([^()]*\))*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\.extractall\s*\(([^()]|\([^()]*\))*\)`, line)
	not i in masked
	regex.match(`\.extractall\s*\(([^()]|\([^()]*\))*\)`, helpers.code(line))
	not regex.match(`\b(filter|members)\s*=`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Django settings check",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
