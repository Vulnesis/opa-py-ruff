# SPDX-License-Identifier: Apache-2.0
# Ruff rule ICN001 (flake8-import-conventions): unconventional import alias
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_icn001

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-ICN001",
	"name": "unconventional import alias",
	"description": "`<value>` should be imported as `<value>`",
	"help_uri": "https://docs.astral.sh/ruff/rules/unconventional-import-alias/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "flake8-import-conventions", "icn"],
	"ruff_code": "ICN001",
	"ruff_linter": "flake8-import-conventions",
	"ruff_name": "unconventional-import-alias",
	"ruff_since": "v0.0.166",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*import\s+(altair|matplotlib|matplotlib\.pyplot|numpy|pandas|seaborn|tensorflow|tkinter|holoviews|panel|plotly\.express|polars|pyarrow|xml\.etree\.ElementTree)\s*$`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*import\s+(altair|matplotlib|matplotlib\.pyplot|numpy|pandas|seaborn|tensorflow|tkinter|holoviews|panel|plotly\.express|polars|pyarrow|xml\.etree\.ElementTree)\s*$`, line)
	not i in masked
	regex.match(`^\s*import\s+(altair|matplotlib|matplotlib\.pyplot|numpy|pandas|seaborn|tensorflow|tkinter|holoviews|panel|plotly\.express|polars|pyarrow|xml\.etree\.ElementTree)\s*$`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Import alias convention not followed",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
