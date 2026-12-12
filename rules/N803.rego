# SPDX-License-Identifier: Apache-2.0
# Ruff rule N803 (pep8-naming): invalid argument name
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_n803

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-N803",
	"name": "invalid argument name",
	"description": "Argument name `<value>` should be lowercase",
	"help_uri": "https://docs.astral.sh/ruff/rules/invalid-argument-name/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pep8-naming", "n"],
	"ruff_code": "N803",
	"ruff_linter": "pep8-naming",
	"ruff_name": "invalid-argument-name",
	"ruff_since": "v0.0.77",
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
	lower(p.name) != p.name
	not d.override
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("Argument name `%s` should be lowercase", [p.name]),
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": p.line + 1,
		"snippet": lines[p.line],
	}
}
