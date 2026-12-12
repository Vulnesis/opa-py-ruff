# SPDX-License-Identifier: Apache-2.0
# Ruff rule TD003 (flake8-todos): missing todo link
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_td003

import rego.v1

metadata := {
	"id": "RUFF-TD003",
	"name": "missing todo link",
	"description": "Missing issue link for this TODO",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-todo-link/",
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
	"ruff_code": "TD003",
	"ruff_linter": "flake8-todos",
	"ruff_name": "missing-todo-link",
	"ruff_since": "v0.0.269",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# A TODO comment with no issue link on its own line or the line after it.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`#\s*TODO\b`, content)
	lines := split(content, "\n")
	some i, line in lines
	regex.match(`#\s*TODO\b`, line)
	not _linked(line)
	not _linked(_line(lines, i + 1))
	finding := {
		"rule_id": metadata.id,
		"message": "Missing issue link on the line following this TODO",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}

_linked(text) if regex.match(`https?://|#\d+\b|\b[A-Z][A-Z0-9]+-\d+\b`, text)

_line(lines, k) := lines[k] if k < count(lines)

_line(lines, k) := "" if k >= count(lines)
