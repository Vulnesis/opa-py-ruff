# SPDX-License-Identifier: Apache-2.0
# Ruff rule S401 (flake8-bandit): suspicious telnetlib import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s401

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S401",
	"name": "suspicious telnetlib import",
	"description": "`telnetlib` and related modules are considered insecure. Use SSH or another encrypted protocol.",
	"help_uri": "https://docs.astral.sh/ruff/rules/suspicious-telnetlib-import/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [319],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S401",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "suspicious-telnetlib-import",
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
	regex.match(`(?m)^import\s+telnetlib\b|^from\s+telnetlib\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^import\s+telnetlib\b|^from\s+telnetlib\b`, line)
	not i in masked
	regex.match(`^import\s+telnetlib\b|^from\s+telnetlib\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "A telnet-related module is imported",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
