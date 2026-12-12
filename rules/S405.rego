# SPDX-License-Identifier: Apache-2.0
# Ruff rule S405 (flake8-bandit): suspicious xml etree import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s405

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S405",
	"name": "suspicious xml etree import",
	"description": "`xml.etree` methods are vulnerable to XML attacks",
	"help_uri": "https://docs.astral.sh/ruff/rules/suspicious-xml-etree-import/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [611],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S405",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "suspicious-xml-etree-import",
	"ruff_since": "v0.1.12",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*(import|from)\s+xml\.etree\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*(import|from)\s+xml\.etree\b`, line)
	not i in masked
	regex.match(`^\s*(import|from)\s+xml\.etree\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "lxml is vulnerable to XML attacks by default",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
