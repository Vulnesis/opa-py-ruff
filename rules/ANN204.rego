# SPDX-License-Identifier: Apache-2.0
# Ruff rule ANN204 (flake8-annotations): missing return type special method
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_ann204

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ANN204",
	"name": "missing return type special method",
	"description": "Missing return type annotation for special method `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/missing-return-type-special-method/",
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
	"ruff_code": "ANN204",
	"ruff_linter": "flake8-annotations",
	"ruff_name": "missing-return-type-special-method",
	"ruff_since": "v0.0.105",
	"ruff_fix": "Sometimes",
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
	not d.arrow
	d.class != ""
	not d.static
	not d.classmethod
	helpers.dunder(d.name)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Missing return type annotation for special method `%s`", [d.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": d.line + 1,
		"snippet": d.text,
	}
}
