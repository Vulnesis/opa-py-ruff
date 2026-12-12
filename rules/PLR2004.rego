# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLR2004 (Pylint): magic value comparison
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plr2004

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLR2004",
	"name": "magic value comparison",
	"description": "Magic value used in comparison, consider replacing `<value>` with a constant variable",
	"help_uri": "https://docs.astral.sh/ruff/rules/magic-value-comparison/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plr"],
	"ruff_code": "PLR2004",
	"ruff_linter": "Pylint",
	"ruff_name": "magic-value-comparison",
	"ruff_since": "v0.0.221",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# A number other than 0, 1 and -1 (and 0.0, 1.0) that is a whole side of a
# comparison (not part of arithmetic). Strings and bytes are allowed, as in ruff's default.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)(==|!=|<|>)\s*-?\.?\d|\d\s*(==|!=|<|>)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`(==|!=|<|>)\s*-?\.?\d|\d\s*(==|!=|<|>)`, line)
	not i in masked
	code := helpers.code(line)
	some m in array.concat(
		regex.find_all_string_submatch_n(`(?:^|[^<>=!])(?:==|!=|<=|>=|<|>)\s*(-?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)\s*(?:[):,\]}]|$|and\b|or\b|if\b|else\b|==|!=|<|>)`, code, -1),
		regex.find_all_string_submatch_n(`(?:^|[(,\[]|\b(?:if|elif|while|and|or|not|return|assert)\s)\s*(-?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)\s*(?:==|!=|<=|>=|<|>)(?:[^<>=]|$)`, code, -1),
	)
	value := to_number(replace(m[1], "_", ""))
	not value in {0, 1, -1}
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Magic value used in comparison, consider replacing `%s` with a constant variable", [m[1]]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
