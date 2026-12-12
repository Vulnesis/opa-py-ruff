# SPDX-License-Identifier: Apache-2.0
# Ruff rule UP035 (pyupgrade): deprecated import
# Clean-room Rego implementation for the Vulnesis CLI input model.

package vulnetix.rules.ruff_up035

import rego.v1

import data.vulnetix.ruff.helpers

metadata := {
	"id": "RUFF-UP035",
	"name": "deprecated import",
	"description": "Import from `<value>` instead: <value>",
	"help_uri": "https://docs.astral.sh/ruff/rules/deprecated-import/",
	"languages": ["python"],
	"severity": "low",
	"level": "warning",
	"kind": "sast",
	"cwe": [],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["python", "ruff", "pyupgrade", "up"],
	"ruff_code": "UP035",
	"ruff_linter": "pyupgrade",
	"ruff_name": "deprecated-import",
	"ruff_since": "v0.0.239",
	"ruff_fix": "Sometimes",
}

_is_py(path) if endswith(path, ".py")
_is_py(path) if endswith(path, ".pyw")

# The pattern is matched against code only: string contents are emptied,
# comments dropped, and lines inside triple-quoted strings skipped.

findings contains finding if {
	some path, content in input.file_contents
	_is_py(path)
	regex.match(`(?m)^\s*from\s+typing\s+import\s+.*\b(List|Dict|Set|FrozenSet|Tuple|Type|Deque|DefaultDict|OrderedDict|Counter|ChainMap|Callable|Iterable|Iterator|Generator|Sequence|Mapping|MutableMapping|MutableSequence|MutableSet|AbstractSet|Awaitable|Coroutine|AsyncIterable|AsyncIterator|AsyncGenerator|Collection|Container|Hashable|Sized|Reversible|KeysView|ItemsView|ValuesView|MappingView|ContextManager|AsyncContextManager|Pattern|Match)\b`, content)
	lines := split(content, "\n")
	masked := helpers.string_lines(lines)
	some i, line in lines
	regex.match(`^\s*from\s+typing\s+import\s+.*\b(List|Dict|Set|FrozenSet|Tuple|Type|Deque|DefaultDict|OrderedDict|Counter|ChainMap|Callable|Iterable|Iterator|Generator|Sequence|Mapping|MutableMapping|MutableSequence|MutableSet|AbstractSet|Awaitable|Coroutine|AsyncIterable|AsyncIterator|AsyncGenerator|Collection|Container|Hashable|Sized|Reversible|KeysView|ItemsView|ValuesView|MappingView|ContextManager|AsyncContextManager|Pattern|Match)\b`, line)
	not i in masked
	regex.match(`^\s*from\s+typing\s+import\s+.*\b(List|Dict|Set|FrozenSet|Tuple|Type|Deque|DefaultDict|OrderedDict|Counter|ChainMap|Callable|Iterable|Iterator|Generator|Sequence|Mapping|MutableMapping|MutableSequence|MutableSet|AbstractSet|Awaitable|Coroutine|AsyncIterable|AsyncIterator|AsyncGenerator|Collection|Container|Hashable|Sized|Reversible|KeysView|ItemsView|ValuesView|MappingView|ContextManager|AsyncContextManager|Pattern|Match)\b`, helpers.code(line))
	finding := {
		"rule_id": metadata.id,
		"message": "Import from deprecated location",
		"artifact_uri": path,
		"severity": metadata.severity,
		"level": metadata.level,
		"start_line": i + 1,
		"snippet": line,
	}
}
