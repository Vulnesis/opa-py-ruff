# SPDX-License-Identifier: Apache-2.0
# Ruff rule ANN003 (flake8-annotations): missing type kwargs
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ann003

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ANN003",
	"name": "missing type kwargs",
	"description": "Missing type annotation for `**<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-type-kwargs/",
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
	"ruff_code": "ANN003",
	"ruff_linter": "flake8-annotations",
	"ruff_name": "missing-type-kwargs",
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
	p.star == "**"
	not p.annotated
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Missing type annotation for `**%s`", [p.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": p.line + 1,
		"snippet": lines[p.line],
	}
}
