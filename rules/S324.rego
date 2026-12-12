# SPDX-License-Identifier: Apache-2.0
# Ruff rule S324 (flake8-bandit): hashlib insecure hash function
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s324

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S324",
	"name": "hashlib insecure hash function",
	"description": "Probable use of insecure hash functions in `<value>`: `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/hashlib-insecure-hash-function/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [327],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S324",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "hashlib-insecure-hash-function",
	"ruff_since": "v0.0.212",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bhashlib\.(md5|sha1|md4|md2)\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bhashlib\.(md5|sha1|md4|md2)\s*\(`, line)
	not i in masked
	regex.match(`\bhashlib\.(md5|sha1|md4|md2)\s*\(`, helpers.code(line))
	not regex.match(`usedforsecurity\s*=\s*False`, line)
	finding := {
		"rule_id": metadata.id,
		"message": "Probable use of insecure hash function",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
