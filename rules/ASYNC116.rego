# SPDX-License-Identifier: Apache-2.0
# Ruff rule ASYNC116 (flake8-async): long sleep not forever
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_async116

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ASYNC116",
	"name": "long sleep not forever",
	"description": "`<value>.sleep()` with >24 hour interval should usually be `<value>.sleep_forever()`",
	"help_uri": "https://docs.astral.sh/ruff/rules/long-sleep-not-forever/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-async", "async"],
	"ruff_code": "ASYNC116",
	"ruff_linter": "flake8-async",
	"ruff_name": "long-sleep-not-forever",
	"ruff_since": "0.13.0",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)\b(asyncio|trio|anyio)\.sleep\s*\(\s*(8[6-9]\d{3}|9\d{4}|\d{6,})(\.\d*)?\s*\)`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`\b(asyncio|trio|anyio)\.sleep\s*\(\s*(8[6-9]\d{3}|9\d{4}|\d{6,})(\.\d*)?\s*\)`, line)
	not i in masked
	regex.match(`\b(asyncio|trio|anyio)\.sleep\s*\(\s*(8[6-9]\d{3}|9\d{4}|\d{6,})(\.\d*)?\s*\)`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "asyncio.sleep() with long timeout",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
