# SPDX-License-Identifier: Apache-2.0
# Ruff rule S605 (flake8-bandit): start process with a shell
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s605

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S605",
	"name": "start process with a shell",
	"description": "Starting a process with a shell: seems safe, but may be changed in the future; consider rewriting without `shell`",
	"help_uri": "https://docs.astral.sh/ruff/rules/start-process-with-a-shell/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [78],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S605",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "start-process-with-a-shell",
	"ruff_since": "v0.0.262",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bos\.(system|popen|popen2|popen3|popen4)\s*\(|\bcommands\.(getoutput|getstatusoutput)\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bos\.(system|popen|popen2|popen3|popen4)\s*\(|\bcommands\.(getoutput|getstatusoutput)\s*\(`, line)
	not i in masked
	regex.match(`\bos\.(system|popen|popen2|popen3|popen4)\s*\(|\bcommands\.(getoutput|getstatusoutput)\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Starting a process with shell injection risk",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
