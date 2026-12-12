# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLC1901 (Pylint): compare to empty string
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plc1901

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLC1901",
	"name": "compare to empty string",
	"description": "`<value>` can be simplified to `<value>` as an empty string is falsey",
	"help_uri": "https://docs.astral.sh/ruff/rules/compare-to-empty-string/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plc"],
	"ruff_code": "PLC1901",
	"ruff_linter": "Pylint",
	"ruff_name": "compare-to-empty-string",
	"ruff_since": "v0.0.255",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(==|!=)\s*(""|'')([^"']|$)|(^|[^"'])(""|'')\s*(==|!=)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(==|!=)\s*(""|'')([^"']|$)|(^|[^"'])(""|'')\s*(==|!=)`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Comparison to empty string",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
