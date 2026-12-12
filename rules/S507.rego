# SPDX-License-Identifier: Apache-2.0
# Ruff rule S507 (flake8-bandit): ssh no host key verification
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_s507

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-S507",
	"name": "ssh no host key verification",
	"description": "Paramiko call with policy set to automatically trust the unknown host key",
	"help_uri": "https://docs.astral.sh/ruff/rules/ssh-no-host-key-verification/",
	"languages": ["python"],
	"severity": "high",
	"level": "error",
	"kind": "sast",
	"cwe": [295],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-bandit", "s"],
	"ruff_code": "S507",
	"ruff_linter": "flake8-bandit",
	"ruff_name": "ssh-no-host-key-verification",
	"ruff_since": "v0.2.0",
	"ruff_fix": "None",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\bset_missing_host_key_policy\s*\(\s*(paramiko\.)?(client\.)?(AutoAddPolicy|WarningPolicy)\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\bset_missing_host_key_policy\s*\(\s*(paramiko\.)?(client\.)?(AutoAddPolicy|WarningPolicy)\b`, line)
	not i in masked
	regex.match(`\bset_missing_host_key_policy\s*\(\s*(paramiko\.)?(client\.)?(AutoAddPolicy|WarningPolicy)\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Paramiko auto-trust or reject host key policy",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
