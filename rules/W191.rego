# SPDX-License-Identifier: Apache-2.0
# Ruff rule W191 (pycodestyle): tab indentation
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_w191

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-W191",
	"name": "tab indentation",
	"description": "Indentation contains tabs",
	"help_uri": "https://docs.astral.sh/ruff/rules/tab-indentation/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pycodestyle", "w", "comments"],
	"ruff_code": "W191",
	"ruff_linter": "pycodestyle",
	"ruff_name": "tab-indentation",
	"ruff_since": "v0.0.254",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\t`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\t`, line)
	not i in masked
	regex.match(`^\t`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Indentation contains tabs",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
