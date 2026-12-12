# SPDX-License-Identifier: Apache-2.0
# Ruff rule TD005 (flake8-todos): missing todo description
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_td005

import rego.v1

metadata := {
	"id": "RUFF-TD005",
	"name": "missing todo description",
	"description": "Missing issue description after `TODO`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-todo-description/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-todos", "td", "comments"],
	"ruff_code": "TD005",
	"ruff_linter": "flake8-todos",
	"ruff_name": "missing-todo-description",
	"ruff_since": "v0.0.269",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)#\s*TODO(\([^)]*\))?\s*:?\s*$`, content)
	lines := split(content, "\n")
	some i, line in lines
	regex.match(`#\s*TODO(\([^)]*\))?\s*:?\s*$`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Missing body in TODO",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
