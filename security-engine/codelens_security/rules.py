"""Tree-sitter based C/C++ rules. Intraprocedural heuristics, not proofs."""
import re

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Parser

LANGS = {"c": Language(tree_sitter_c.language()), "cpp": Language(tree_sitter_cpp.language())}
FORMAT_ARG = {"printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "syslog": 1}
NULLABLE = {"malloc", "calloc", "realloc", "strdup", "strndup", "fopen", "popen"}
DEREF_CALLS = {"strcpy", "strncpy", "strcat", "memcpy", "memset", "memmove", "fgetc", "fgets", "fread", "fwrite", "fclose", "strlen", "sprintf", "snprintf"}
STRINGS = {"string_literal", "concatenated_string", "raw_string_literal"}
UNKNOWN_FN = "<top level>"


def text(n):
    return n.text.decode("utf-8", "replace") if n is not None else ""


def walk(n):
    stack = [n]
    while stack:
        x = stack.pop()
        yield x
        stack.extend(reversed(x.children))


def parse(code, language):
    return Parser(LANGS[language]).parse(code.encode("utf-8", "replace")).root_node


def functions(root):
    """Top-most function definitions: [(name, start line, end line, source, node)]."""
    out = []
    for n in walk(root):
        if n.type == "function_definition":
            d = n.child_by_field_name("declarator")
            while d is not None and d.type != "function_declarator":
                d = d.child_by_field_name("declarator") or next((c for c in d.children if c.type == "function_declarator"), None)
            name = text(d.child_by_field_name("declarator")) if d is not None else "?"
            out.append((name, n.start_point[0] + 1, n.end_point[0] + 1, text(n), n))
    return out


def callee(n):
    return text(n.child_by_field_name("function")) if n.type == "call_expression" else ""


def args(n):
    a = n.child_by_field_name("arguments")
    return [c for c in a.named_children if c.type != "comment"] if a is not None else []


def uses(node, var):
    return any(n.type == "identifier" and text(n) == var for n in walk(node))


def unwrap(n):
    while n is not None and n.type in ("cast_expression", "parenthesized_expression"):
        n = n.child_by_field_name("value") if n.type == "cast_expression" else (n.named_children[0] if n.named_children else None)
    return n


def assigned(stmt):
    """(variable, value node) pairs assigned by the statement."""
    for n in walk(stmt):
        if n.type == "init_declarator":
            d, v = n.child_by_field_name("declarator"), n.child_by_field_name("value")
            while d is not None and d.type == "pointer_declarator":
                d = d.child_by_field_name("declarator")
            if d is not None and d.type == "identifier":
                yield text(d), v
        elif n.type == "assignment_expression" and text(n.child_by_field_name("operator")) == "=":
            left = n.child_by_field_name("left")
            if left.type == "identifier":
                yield text(left), n.child_by_field_name("right")


def dereferences(stmt, var):
    for n in walk(stmt):
        if n.type == "sizeof_expression":
            continue
        if n.type == "pointer_expression" and text(n).startswith("*") and text(unwrap(n.child_by_field_name("argument"))) == var:
            return n
        if n.type in ("field_expression", "subscript_expression"):
            if n.type == "field_expression" and "->" not in text(n)[len(var):len(var) + 2]:
                continue
            if text(unwrap(n.child_by_field_name("argument"))) == var:
                return n
        if callee(n) in DEREF_CALLS and any(text(unwrap(a)) == var for a in args(n)):
            return n
    return None


def checks(stmt, var):
    if stmt.type in ("if_statement", "while_statement", "for_statement", "do_statement", "switch_statement"):
        c = stmt.child_by_field_name("condition")
        if c is not None and uses(c, var):
            return True
    for n in walk(stmt):
        if n.type == "conditional_expression" and uses(n.child_by_field_name("condition"), var):
            return True
        if n.type == "binary_expression" and text(n.child_by_field_name("operator")) == "&&" and uses(n.child_by_field_name("left"), var):
            return True
        if "assert" in callee(n).lower() and uses(n, var):
            return True
    return False


class Analyzer:
    def __init__(self):
        self.found = []

    def add(self, rule, sev, conf, cwe, title, desc, node):
        self.found.append({"rule_id": rule, "severity": sev, "confidence": conf, "cwe_id": cwe, "title": title, "description": desc,
                           "start_line": node.start_point[0] + 1, "end_line": node.end_point[0] + 1})

    def run(self, root):
        for n in walk(root):
            if n.type == "call_expression":
                self.call(n)
            elif n.type == "compound_statement":
                self.block(n)
        for f in functions(root):
            self.function(f[4])
        return self.found

    def call(self, n):
        name, a = callee(n), args(n)
        name = name.removeprefix("std::").removeprefix("::")
        lit = lambda i: i < len(a) and unwrap(a[i]) is not None and unwrap(a[i]).type in STRINGS
        if name == "gets":
            self.add("CLX-GETS", "critical", 0.95, "CWE-242", "Use of gets()", "gets() reads unbounded input and can always overflow.", n)
        elif name in ("strcpy", "strcat", "stpcpy") and len(a) == 2 and not lit(1):
            self.add("CLX-UNBOUNDED-COPY", "high", 0.6, "CWE-120", f"Unbounded {name}()",
                     f"{name}() copies without a size limit. Whether it overflows depends on the source length.", n)
        elif name in ("sprintf", "vsprintf") and len(a) >= 2 and (not lit(1) or re.search(r"%[-+ #0]*s", text(a[1]))):
            self.add("CLX-SPRINTF", "high", 0.55, "CWE-120", f"Unbounded {name}()", f"{name}() writes a variable-length string without a size limit.", n)
        elif name in ("scanf", "fscanf", "sscanf"):
            i = 0 if name == "scanf" else 1
            if i < len(a) and re.search(r"%l?s", text(a[i])):
                self.add("CLX-SCANF", "high", 0.85, "CWE-120", f"{name}() with unbounded %s", "%s without a field width reads unlimited input.", n)
        elif name in ("system", "popen", "_popen", "wordexp") and a and not lit(0):
            self.add("CLX-COMMAND", "high", 0.6, "CWE-78", f"Non-constant command passed to {name}()",
                     "The command is not a literal. If any part comes from a user, it can be injected.", n)
        elif name in ("tmpnam", "mktemp", "tempnam"):
            self.add("CLX-TMPNAM", "medium", 0.8, "CWE-377", f"Insecure {name}()", "The returned name can be claimed by another process first.", n)
        elif name == "rand" and not a:
            self.add("CLX-RAND", "low", 0.3, "CWE-338", "rand() is not cryptographically secure", "Relevant only if the value is used for security.", n)
        if name in FORMAT_ARG and len(a) > FORMAT_ARG[name]:
            f = unwrap(a[FORMAT_ARG[name]])
            last = len(a) == FORMAT_ARG[name] + 1 or name.startswith("v")
            if f is not None and f.type in ("identifier", "subscript_expression", "field_expression") and not name.startswith("v") \
                    and not text(f).isupper():
                self.add("CLX-FORMAT", "high" if last else "medium", 0.75 if last else 0.4, "CWE-134", f"Non-literal format string in {name}()",
                         "The format is a variable. If attacker-controlled, memory can be read or written.", n)
        if name in ("malloc", "alloca") and a:
            e = unwrap(a[0])
            if e is not None and e.type == "binary_expression" and text(e.child_by_field_name("operator")) == "*":
                parts = [e.child_by_field_name("left"), e.child_by_field_name("right")]
                const = [p.type in ("number_literal", "sizeof_expression") or text(p).isupper() for p in parts]
                if not all(const):
                    v = next(p for p, c in zip(parts, const) if not c)
                    if not self.guarded(n, v):
                        self.add("CLX-ALLOC-MUL", "medium", 0.5, "CWE-190", "Unchecked multiplication in allocation size",
                                 "The product may wrap, so the allocation may be smaller than expected.", n)
        if name in ("memcpy", "memmove", "strncpy", "read", "recv", "fread") and len(a) >= 3:
            self.copy(name, n, a)

    def guarded(self, node, expr):
        """True when an earlier condition in the same function mentions a variable of `expr`."""
        fn = node
        while fn is not None and fn.type != "function_definition":
            fn = fn.parent
        if fn is None:
            return False
        names = {text(x) for x in walk(expr) if x.type in ("identifier", "field_identifier")}
        for x in walk(fn):
            if x.start_byte >= node.start_byte:
                break
            if x.type in ("if_statement", "while_statement", "for_statement", "conditional_expression"):
                c = x.child_by_field_name("condition")
                if c is not None and names & {text(y) for y in walk(c) if y.type in ("identifier", "field_identifier")}:
                    return True
        return any(callee(x) in ("min", "MIN", "std::min") for x in walk(expr))

    def arrays(self, fn):
        out = {}
        for n in walk(fn):
            if n.type == "array_declarator":
                d, s = n.child_by_field_name("declarator"), n.child_by_field_name("size")
                if d is not None and d.type == "identifier" and s is not None and n.parent.type in ("declaration", "init_declarator"):
                    out[text(d)] = text(s)
        return out

    def copy(self, name, n, a):
        fn = n
        while fn is not None and fn.type != "function_definition":
            fn = fn.parent
        if fn is None:
            return
        buf, size = (a[1], a[2]) if name in ("read", "recv") else (a[0], a[2])
        buf, size = unwrap(buf), unwrap(size)
        if buf is None or size is None or text(buf) not in self.arrays(fn):
            return
        if size.type in ("number_literal", "sizeof_expression") or "sizeof" in text(size) or text(size).isupper():
            return
        if not self.guarded(n, size):
            self.add("CLX-COPY-LEN", "high", 0.55, "CWE-120", f"Unchecked length in {name}()",
                     f"The length is a variable with no visible check, and the destination '{text(buf)}' is a fixed-size array.", n)

    def function(self, fn):
        arrays = self.arrays(fn)
        for loop in walk(fn):
            if loop.type != "for_statement":
                continue
            c = loop.child_by_field_name("condition")
            if c is None or c.type != "binary_expression" or text(c.child_by_field_name("operator")) != "<=":
                continue
            i, bound = text(c.child_by_field_name("left")), text(c.child_by_field_name("right"))
            for s in walk(loop):
                if s.type == "subscript_expression":
                    inner = re.fullmatch(r"(\w+)\s*\[\s*(\w+)\s*\]", text(s))
                    if inner and inner[2] == i and arrays.get(inner[1]) == bound:
                        p = s.parent
                        write = p.type == "assignment_expression" and p.child_by_field_name("left") == s
                        self.add("CLX-OFF-BY-ONE", "high", 0.9, "CWE-787" if write else "CWE-125", "Off-by-one array access",
                                 f"The loop reaches index {bound}, one past the end of '{inner[1]}'.", s)
                        break

    def block(self, b):
        stmts = [s for s in b.named_children if s.type != "comment"]
        for k, s in enumerate(stmts):
            if s.type == "expression_statement" and s.named_children and callee(s.named_children[0]) == "free":
                a = args(s.named_children[0])
                if a and unwrap(a[0]) is not None and unwrap(a[0]).type == "identifier":
                    self.after_free(text(unwrap(a[0])), stmts[k + 1:])
            for var, v in list(assigned(s)) if s.type in ("declaration", "expression_statement") else []:
                v = unwrap(v)
                if v is not None and callee(v) in NULLABLE:
                    self.nullable(var, callee(v), stmts[k + 1:])

    def after_free(self, var, rest):
        for s in rest:
            frees = [n for n in walk(s) if callee(n) == "free" and args(n) and text(unwrap(args(n)[0])) == var]
            reassigned = any(v == var for v, _ in assigned(s))
            if reassigned and not frees:
                return
            if frees and s.type == "expression_statement":
                self.add("CLX-DOUBLE-FREE", "high", 0.85, "CWE-415", f"Double free of '{var}'", "The pointer is freed again without reassignment.", s)
                return
            hit = dereferences(s, var) or next((n for n in walk(s) if n.type == "call_expression" and callee(n) != "free"
                                                and any(text(unwrap(x)) == var for x in args(n))), None)
            if hit is None and s.type == "return_statement" and s.named_children and text(unwrap(s.named_children[0])) == var:
                hit = s
            if hit is not None:
                self.add("CLX-UAF", "critical", 0.8, "CWE-416", f"Use of '{var}' after free", "The pointer is used after being released on the same path.", hit)
                return
            if uses(s, var) or s.type in ("return_statement", "goto_statement", "break_statement", "continue_statement"):
                return

    def nullable(self, var, fn, rest):
        for s in rest:
            if checks(s, var) or any(v == var for v, _ in assigned(s)):
                return
            hit = dereferences(s, var)
            if hit is not None:
                self.add("CLX-NULL", "medium", 0.65, "CWE-476", f"Unchecked {fn}() result '{var}'", f"{fn}() can return NULL, but '{var}' is used without a check.", hit)
                return
            if s.type == "return_statement":
                return


def analyze(code, language):
    root = parse(code, language)
    seen, out = set(), []
    for f in Analyzer().run(root):
        key = (f["rule_id"], f["start_line"], f["title"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out, root
