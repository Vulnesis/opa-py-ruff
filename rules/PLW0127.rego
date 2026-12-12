# SPDX-License-Identifier: Apache-2.0
# Ruff rule PLW0127 (Pylint): self assigning variable
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_plw0127

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-PLW0127",
	"name": "self assigning variable",
	"description": "Self-assignment of variable `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/self-assigning-variable/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pylint", "plw"],
	"ruff_code": "PLW0127",
	"ruff_linter": "Pylint",
	"ruff_name": "self-assigning-variable",
	"ruff_since": "v0.0.281",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# `x = x` and `a, b = a, b`: a plain name assigned to itself (attributes are
# not reported, as in ruff). Spaces around `=` are required so a keyword
# argument on a continuation line (`name=name`) is not read as a statement.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*[A-Za-z_][\w, ]*=[^=]`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*[A-Za-z_][\w, ]*=[^=]`, line)
	not i in masked
	m := regex.find_all_string_submatch_n(`^\s*([A-Za-z_]\w*(\s*,\s*[A-Za-z_]\w*)*)\s+=\s+([A-Za-z_]\w*(\s*,\s*[A-Za-z_]\w*)*)\s*$`, helpers.code(line), 1)
	count(m) == 1
	targets := [trim_space(t) | some t in split(m[0][1], ",")]
	values := [trim_space(v) | some v in split(m[0][3], ",")]
	count(targets) == count(values)
	some k, name in targets
	values[k] == name
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Self-assignment of variable `%s`", [name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
