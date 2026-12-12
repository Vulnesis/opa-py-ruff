# SPDX-License-Identifier: Apache-2.0
# Ruff rule ANN001 (flake8-annotations): missing type function argument
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ann001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ANN001",
	"name": "missing type function argument",
	"description": "Missing type annotation for function argument `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-type-function-argument/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-annotations", "ann"],
	"ruff_code": "ANN001",
	"ruff_linter": "flake8-annotations",
	"ruff_name": "missing-type-function-argument",
	"ruff_since": "v0.0.105",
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
	not p.annotated
	helpers.param_checked(d, p)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Missing type annotation for function parameter `%s`", [p.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": p.line + 1,
		"snippet": lines[p.line],
	}
}
