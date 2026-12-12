# SPDX-License-Identifier: Apache-2.0
# Ruff rule RUF013 (Ruff-specific rules): implicit optional
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ruf013

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-RUF013",
	"name": "implicit optional",
	"description": "PEP 484 prohibits implicit `Optional`",
	"help_uri": "https://docs.astral.sh/ruff/rules/implicit-optional/",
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
	"ruff_code": "RUF013",
	"ruff_linter": "Ruff-specific rules",
	"ruff_name": "implicit-optional",
	"ruff_since": "v0.0.273",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(async\s+)?def\s.*[(,]\s*\w+\s*:\s*(int|str|float|bool|bytes|list|dict|set|tuple)\s*=\s*None\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*(async\s+)?def\s.*[(,]\s*\w+\s*:\s*(int|str|float|bool|bytes|list|dict|set|tuple)\s*=\s*None\b`, line)
	not i in masked
	regex.match(`^\s*(async\s+)?def\s.*[(,]\s*\w+\s*:\s*(int|str|float|bool|bytes|list|dict|set|tuple)\s*=\s*None\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "PEP 484 disallows implicit Optional",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
