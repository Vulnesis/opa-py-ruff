package vulnetix.ruff.helpers

import rego.v1

is_py(path) if endswith(path, ".py")
is_py(path) if endswith(path, ".pyw")

lines_of(path) := split(input.file_contents[path], "\n")

# Returns true when the line (lowercased) is not a comment-only line
not_comment(line) if not startswith(trim_space(line), "#")

# Strips leading whitespace
trim_space(s) := trim_left(s, " \t")

# Returns indentation depth (number of leading spaces)
indent(line) := count(regex.find_n(`^ *`, line, 1)[0])

# --- Code views -----------------------------------------------------------
#
# Most rules match one line of text. These helpers give them a view of the
# line that holds only code, so a pattern does not fire on prose in a
# docstring, on a comment, or on the contents of a string literal.

# String literals on one line, with their prefix kept outside the match.
string_literal_re := `"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'`

# code(line) is the line with each one-line string literal emptied (its
# quotes and any prefix stay, so `f"..."` reads `f""`) and any comment
# dropped.
code(line) := regex.replace(regex.replace(line, string_literal_re, `""`), `#.*$`, "")

# string_lines(lines) is the set of line indices that open, lie inside or
# close a triple-quoted string: docstrings, SQL and generated code. A line
# with an odd number of triple quotes toggles in or out of a string.
string_lines(lines) := {j |
	toggles := [i | some i, l in lines; count(regex.find_n(`"""|'''`, l, -1)) % 2 == 1]
	pairs := floor(count(toggles) / 2)
	pairs > 0
	some k in numbers.range(0, pairs - 1)
	some j in numbers.range(toggles[2 * k], toggles[(2 * k) + 1])
}

# --- Function signatures --------------------------------------------------
#
# Signatures are read from the text, not an AST. Each `def` line is joined
# with the lines after it (string literals emptied, comments dropped) and
# matched up to the closing `)`, allowing two levels of nested brackets.
# Where the enclosing scope matters, only the shapes that can be read without
# ambiguity are classified: module-level functions, and methods that sit
# directly in the body of a module-level class. Rules that need the scope
# skip every other def, so they miss some cases rather than report ones ruff
# would not.

def_re := `^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*(?:\[[^\]\n]*\])?[ \t]*\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)[ \t]*(->)?`

def_line_re := `^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)`

is_code_line(line) if {
	t := trim_right(trim_space(line), " \t\r")
	t != ""
	not startswith(t, "#")
}

newlines(s) := count(s) - count(replace(s, "\n", ""))

dunder(name) if regex.match(`^__\w+__$`, name)

# decorators(lines, i) is the set of decorator lines directly above line i.
decorators(lines, i) := {trim_space(lines[i - k]) |
	some k in numbers.range(1, 8)
	i - k >= 0
	every m in numbers.range(1, k) {
		startswith(trim_space(lines[i - m]), "@")
	}
}

has_decorator(decos, pattern) if {
	some d in decos
	regex.match(pattern, d)
}

decorated(decos, pattern) if has_decorator(decos, pattern)

decorated(decos, pattern) := false if not has_decorator(decos, pattern)

# Names with an @overload variant: ruff skips them and their implementation.
overloaded(lines) := {name |
	some i, line in lines
	m := regex.find_all_string_submatch_n(def_line_re, line, 1)
	count(m) == 1
	has_decorator(decorators(lines, i), `^@(typing\.|t\.)?overload\b`)
	name := m[0][1]
}

# enclosing_class(lines, top, i) is the name of the class a def at line i
# belongs to, when the def sits directly in the body of a module-level class:
# the nearest earlier column-0 line is the class header and the def is
# indented like the first line of the class body.
enclosing_class(lines, top, i) := name if {
	n := indent_width(lines[i])
	n > 0
	p := max([j | some j in top; j < i])
	cm := regex.find_all_string_submatch_n(`^class[ \t]+(\w+)`, lines[p], 1)
	count(cm) == 1
	body := [k |
		some k in numbers.range(p + 1, min([p + 200, count(lines) - 1]))
		is_code_line(lines[k])
	]
	indent_width(lines[body[0]]) == n
	name := cm[0][1]
}

indent_width(line) := count(line) - count(trim_space(line))

# private_module(path): some part of the path is `_name` (not a dunder).
private_module(path) if {
	some seg in split(path, "/")
	stem := regex.replace(seg, `\.pyw?$`, "")
	startswith(stem, "_")
	not dunder(stem)
}

# private_stem(path): the file itself is `_name.py`.
private_stem(path) if {
	parts := split(path, "/")
	stem := regex.replace(parts[count(parts) - 1], `\.pyw?$`, "")
	startswith(stem, "_")
	not dunder(stem)
}

# defs(path, lines) is every def in the file with its parsed signature and
# context. Defs inside a triple-quoted string (generated code, doctests) and
# overloaded names are left out.
defs(path, lines) := {d |
	top := [j | some j, l in lines; regex.match(`^[^\s#]`, l)]
	over := overloaded(lines)
	masked := string_lines(lines)
	some i, line in lines
	regex.match(`^[ \t]*(?:async[ \t]+)?def[ \t]`, line)
	not i in masked
	raw := concat("\n", array.slice(lines, i, i + 60))
	sig := regex.replace(regex.replace(raw, string_literal_re, `""`), `#[^\n]*`, "")
	m := regex.find_all_string_submatch_n(def_re, sig, 1)
	count(m) == 1
	not m[0][1] in over
	decos := decorators(lines, i)
	cls := object.get({"c": c | c := enclosing_class(lines, top, i)}, "c", "")
	d := {
		"path": path,
		"line": i,
		"text": line,
		"name": m[0][1],
		"params": m[0][2],
		"head_nl": newlines(m[0][0]) - newlines(m[0][2]),
		"arrow": m[0][3] != "",
		"top": indent_width(line) == 0,
		"class": cls,
		"static": decorated(decos, `^@(\w+\.)?staticmethod\b`),
		"classmethod": decorated(decos, `^@(\w+\.)?classmethod\b`),
		"setter": decorated(decos, `^@\w+\.(setter|deleter)\b`),
		"override": decorated(decos, `^@(typing\.|typing_extensions\.)?override\b`),
	}
}

bracket_re := `\[[^\[\]()\n]*\]|\([^\[\]()\n]*\)|\{[^{}\[\]()\n]*\}`

# params(d) is the parameters of a parsed def. Brackets on one line are
# collapsed so their commas do not split; if a bracket spans lines, only the
# parameters before it are read. Each parameter carries the line it is on.
params(d) := [p |
	flat := regex.replace(regex.replace(regex.replace(d.params, bracket_re, "0"), bracket_re, "0"), bracket_re, "0")
	pre := regex.replace(flat, `[\[\](){}][\s\S]*$`, "")
	pieces := split(pre, ",")
	some k, piece in pieces
	pm := regex.find_all_string_submatch_n(`^\s*(\*{0,2})([A-Za-z_]\w*)\s*(:|=|$)`, piece, 1)
	count(pm) == 1
	lead := regex.find_n(`^\s*`, piece, 1)[0]
	p := {
		"index": k,
		"star": pm[0][1],
		"name": pm[0][2],
		"annotated": pm[0][3] == ":",
		"annotation": param_part(`^\s*\**\w+\s*:\s*([^=]*?)\s*(=[\s\S]*)?$`, piece),
		"default": param_part(`^[^=]*=\s*([\s\S]*?)\s*$`, piece),
		"kwonly": is_keyword_only(pieces, k),
		"line": ((d.line + d.head_nl) + newlines(concat(",", array.slice(pieces, 0, k)))) + newlines(lead),
	}
]

param_part(pattern, piece) := m[0][1] if {
	m := regex.find_all_string_submatch_n(pattern, piece, 1)
	count(m) == 1
}

param_part(pattern, piece) := "" if count(regex.find_all_string_submatch_n(pattern, piece, 1)) == 0

is_keyword_only(pieces, k) if keyword_only(pieces, k)

is_keyword_only(pieces, k) := false if not keyword_only(pieces, k)

# keyword_only(pieces, k): a bare `*` or a `*args` comes before piece k.
keyword_only(pieces, k) if {
	some j in numbers.range(0, k - 1)
	j < k
	regex.match(`^\s*\*(\s*$|\s*[A-Za-z_])`, pieces[j])
}

# Methods skip their first parameter (self or cls). Outside a known class
# body the first parameter is skipped only when it is named like one.
skips_first(d) if {
	d.class != ""
	not d.static
}

skips_first(d) if {
	d.class == ""
	not d.top
	ps := params(d)
	ps[0].index == 0
	ps[0].star == ""
	ps[0].name in {"self", "cls", "mcs", "mcls", "metacls", "klass"}
}

# param_checked(d, p): p is a parameter ruff's ANN rules look at.
param_checked(d, p) if p.index > 0

param_checked(d, p) if {
	p.index == 0
	not skips_first(d)
}
