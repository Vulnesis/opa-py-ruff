# SPDX-License-Identifier: Apache-2.0
# Ruff rule W391 (pycodestyle): too many newlines at end of file
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_w391

import rego.v1

metadata := {
	"id": "RUFF-W391",
	"name": "too many newlines at end of file",
	"description": "Too many newlines at end of <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/too-many-newlines-at-end-of-file/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pycodestyle", "w"],
	"ruff_code": "W391",
	"ruff_linter": "pycodestyle",
	"ruff_name": "too-many-newlines-at-end-of-file",
	"ruff_since": "v0.3.3",
	"ruff_fix": "Always",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# One finding per file, on its first trailing blank line, when the file ends
# with blank lines.
findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`\n[ \t\r]*\n\s*$`, content)
	trimmed := regex.replace(content, `\s+$`, "")
	trimmed != ""
	n := count(split(trimmed, "\n"))
	finding := {
		"rule_id": metadata.id,
		"message": "Too many newlines at end of file",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": n + 1,
		"snippet": "",
	}
}
