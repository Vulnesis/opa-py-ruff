# SPDX-License-Identifier: Apache-2.0
# Ruff rule T203 (flake8-print): p print
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_t203

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-T203",
	"name": "p print",
	"description": "`pprint` found",
	"help_uri": "https://docs.astral.sh/ruff/rules/p-print/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-print", "t"],
	"ruff_code": "T203",
	"ruff_linter": "flake8-print",
	"ruff_name": "p-print",
	"ruff_since": "v0.0.57",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(^|[^\w.])pprint\s*\(|\bpprint\.pprint\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(^|[^\w.])pprint\s*\(|\bpprint\.pprint\s*\(`, line)
	not i in masked
	regex.match(`(^|[^\w.])pprint\s*\(|\bpprint\.pprint\s*\(`, helpers.code(line))
	not regex.match(`^\s*(async\s+)?def\s`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "pprint() found",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
