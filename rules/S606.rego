# SPDX-License-Identifier: Apache-2.0
# Ruff rule S606 (flake8-bandit): start process with no shell
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s606

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S606",
	"name": "start process with no shell",
	"description": "Starting a process without a shell",
	"help_uri": "https://docs.astral.sh/ruff/rules/start-process-with-no-shell/",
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
	"ruff_code": "S606",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "start-process-with-no-shell",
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
	regex.match(`(?m)\bos\.(execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawnl|spawnle|spawnlp|spawnlpe|spawnv|spawnve|spawnvp|spawnvpe|startfile)\s*\(`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bos\.(execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawnl|spawnle|spawnlp|spawnlpe|spawnv|spawnve|spawnvp|spawnvpe|startfile)\s*\(`, line)
	not i in masked
	regex.match(`\bos\.(execl|execle|execlp|execlpe|execv|execve|execvp|execvpe|spawnl|spawnle|spawnlp|spawnlpe|spawnv|spawnve|spawnvp|spawnvpe|startfile)\s*\(`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Starting a process without a shell",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
