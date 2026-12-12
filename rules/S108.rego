# SPDX-License-Identifier: Apache-2.0
# Ruff rule S108 (flake8-bandit): hardcoded temp file
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s108

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S108",
	"name": "hardcoded temp file",
	"description": "Probable insecure usage of temporary file or directory: '{}'",
	"help_uri": "https://docs.astral.sh/ruff/rules/hardcoded-temp-file/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [377],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S108",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "hardcoded-temp-file",
	"ruff_since": "v0.0.211",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# Comment lines and lines inside triple-quoted strings are skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)["'](/tmp|/var/tmp|/dev/shm)(/[^"']*)?["']`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`["'](/tmp|/var/tmp|/dev/shm)(/[^"']*)?["']`, line)
	not i in masked
	helpers.not_comment(line)
	finding := {
		"rule_id": metadata.id,
		"message": "Probable insecure usage of temp file/directory",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
