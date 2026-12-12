# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP009 (pyupgrade): utf8 encoding declaration
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up009

import rego.v1

metadata := {
	"id": "RUFF-UP009",
	"name": "utf8 encoding declaration",
	"description": "UTF-8 encoding declaration is unnecessary",
	"help_uri": "https://docs.astral.sh/ruff/rules/utf8-encoding-declaration/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up", "comments"],
	"ruff_code": "UP009",
	"ruff_linter": "pyupgrade",
	"ruff_name": "utf8-encoding-declaration",
	"ruff_since": "v0.0.155",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^#.*coding[:=]\s*(utf-?8|UTF-?8)\b`, content)
	lines := split(content, "\n")
	some i, line in lines
	i < 2
	regex.match(`^#.*coding[:=]\s*(utf-?8|UTF-?8)\b`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "UTF-8 encoding declaration is unnecessary",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
