# SPDX-License-Identifier: Apache-2.0
# Ruff rule FBT001 (flake8-boolean-trap): boolean type hint positional argument
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_fbt001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-FBT001",
	"name": "boolean type hint positional argument",
	"description": "Boolean-typed positional argument in function definition",
	"help_uri": "https://docs.astral.sh/ruff/rules/boolean-type-hint-positional-argument/",
	"languages": ["python"],
	"severity": "medium",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-boolean-trap", "fbt"],
	"ruff_code": "FBT001",
	"ruff_linter": "flake8-boolean-trap",
	"ruff_name": "boolean-type-hint-positional-argument",
	"ruff_since": "v0.0.127",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Signatures and their enclosing class come from helpers.defs, which reads
# them from text. Where the scope matters only module-level functions and
# methods directly in a module-level class are classified; other defs are
# skipped rather than guessed.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^[ \t]*(async[ \t]+)?def[ \t]`, content)
	lines := split(content, "\n")
	some d in helpers.defs(path, lines)
	some p in helpers.params(d)
	p.star == ""
	not p.kwonly
	p.annotation == "bool"
	helpers.param_checked(d, p)
	not d.setter
	not d.override
	finding := {
		"rule_id": metadata.id,
		"message": "Boolean-typed positional argument in function definition",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": p.line + 1,
		"snippet": lines[p.line],
	}
}
