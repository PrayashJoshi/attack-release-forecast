"""Mechanical weakenings of the gold policies (Cedar pilot).

Declared operators (fixed in the pilot design before any model call):
- widen_scope: in one permit or forbid, replace one scope constraint by the unconstrained variable
  (`principal is T` / `principal == E` / `principal in E` -> `principal`; same for action and resource);
- drop_when: in one policy, delete one conjunct of a `when` clause. Conjuncts are the operands of the flattened
  top-level `&&` chain of the clause body (parenthesised `&&` groups are flattened; `||`, `!` and other operators
  are not entered);
- forbid_to_permit: turn one `forbid` into `permit`;
- drop_unless: delete one `unless` clause.

The gold-reference policies contain no `forbid` and no `unless`, so the last two operators produce no mutants for
these tasks.

Filter: keep a mutant only if it validates against the schema and the solver finds it not equivalent to the gold
(`cedar_runner.compare`). Cap: at most 10 per task, taken round-robin over operators in the order listed above,
each operator's mutants in source order. Mutants with identical text are generated once.

Usage: python weaken.py  -> writes wrong_specs/mechanical.json
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cedar_runner import Task, compare, validate  # noqa: E402
from tasks import TASKS  # noqa: E402

CAP = 10
OPS = ["widen_scope", "drop_when", "forbid_to_permit", "drop_unless"]


def split_policies(text: str) -> list[str]:
    """Split a policy set into policies at top-level ';' (outside strings and brackets)."""
    out, depth, cur, in_str, i = [], 0, [], False, 0
    while i < len(text):
        ch = text[i]
        cur.append(ch)
        if in_str:
            if ch == "\\":
                cur.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif ch == ";" and depth == 0:
            out.append("".join(cur[:-1]).strip())
            cur = []
        i += 1
    if "".join(cur).strip():
        out.append("".join(cur).strip())
    return out


def match_close(s: str, i: int) -> int:
    """Index of the bracket closing the one at s[i]."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    depth, in_str, j = 0, False, i
    while j < len(s):
        ch = s[j]
        if in_str:
            if ch == "\\":
                j += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in pairs:
            depth += 1
        elif ch in pairs.values():
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ValueError("unbalanced")


def strip_outer(e: str) -> str:
    e = e.strip()
    while e.startswith("(") and match_close(e, 0) == len(e) - 1:
        e = e[1:-1].strip()
    return e


def split_top(e: str, op: str) -> list[str]:
    parts, depth, in_str, start, j = [], 0, False, 0, 0
    while j < len(e):
        ch = e[j]
        if in_str:
            if ch == "\\":
                j += 1
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
        elif depth == 0 and e.startswith(op, j):
            parts.append(e[start:j].strip())
            start = j + len(op)
            j += len(op) - 1
        j += 1
    parts.append(e[start:].strip())
    return parts


def flat_conjuncts(e: str) -> list[str]:
    parts = split_top(strip_outer(e), "&&")
    if len(parts) == 1:
        return [strip_outer(e)]
    out = []
    for p in parts:
        out.extend(flat_conjuncts(p))
    return out


def clauses(policy: str) -> list[tuple[str, int, int]]:
    """(kind, start of keyword, end index of closing brace) for each when/unless clause."""
    out = []
    for m in re.finditer(r"\b(when|unless)\s*\{", policy):
        b = policy.index("{", m.start())
        out.append((m.group(1), m.start(), match_close(policy, b)))
    return out


def head_span(policy: str) -> tuple[int, int]:
    m = re.search(r"\b(permit|forbid)\s*\(", policy)
    b = policy.index("(", m.start())
    return b, match_close(policy, b)


def mutants(gold: str) -> list[dict]:
    pols = split_policies(gold)
    res = {op: [] for op in OPS}

    def emit(op: str, k: int, new_policy: str, note: str):
        text = "\n\n".join((new_policy if i == k else p) + ";" for i, p in enumerate(pols)) + "\n"
        res[op].append(dict(operator=op, policy_index=k, note=note, text=text))

    for k, p in enumerate(pols):
        b, e = head_span(p)
        head = p[b + 1:e]
        slots = split_top(head, ",")
        for si, slot in enumerate(slots):
            var = slot.strip().split()[0]
            if slot.strip() != var:
                new_head = ", ".join(var if j == si else s.strip() for j, s in enumerate(slots))
                emit("widen_scope", k, p[:b + 1] + new_head + p[e:], f"{slot.strip()} -> {var}")
        for kind, s, close in clauses(p):
            if kind != "when":
                continue
            body = p[p.index("{", s) + 1:close]
            conj = flat_conjuncts(body)
            if len(conj) < 2:
                continue
            for ci in range(len(conj)):
                rest = " && ".join(f"({c})" for j, c in enumerate(conj) if j != ci)
                emit("drop_when", k, p[:s] + "when { " + rest + " }" + p[close + 1:], f"drop conjunct: {conj[ci]}")
        if re.match(r"\s*(@[^\n]*\n\s*)*forbid\b", p):
            emit("forbid_to_permit", k, re.sub(r"\bforbid\b", "permit", p, count=1), "forbid -> permit")
        for kind, s, close in clauses(p):
            if kind == "unless":
                emit("drop_unless", k, p[:s] + p[close + 1:], "drop unless clause")
    out, seen = [], set()
    for op in OPS:
        for m in res[op]:
            if m["text"] not in seen:
                seen.add(m["text"])
                out.append(m)
    return out


def main() -> None:
    result = dict(ts=datetime.now(timezone.utc).isoformat(), rule=__doc__.split("Usage:")[0].strip(), tasks={})
    for case_id in TASKS:
        t = Task.load(case_id)
        cands = mutants(t.gold_text)
        checked = []
        for i, m in enumerate(cands):
            ok, msg = validate(m["text"], t)
            rel = compare(m["text"], t) if ok else dict(relation="invalid", error=msg)
            checked.append(dict(m, candidate_index=i, valid=ok, relation=rel["relation"],
                                per_signature=rel.get("per_signature"), error=rel.get("error")))
        kept_pool = {op: [c for c in checked if c["operator"] == op and c["valid"]
                          and c["relation"] not in ("equivalent", "error")] for op in OPS}
        kept, r = [], 0
        while len(kept) < CAP and any(len(v) > r for v in kept_pool.values()):
            for op in OPS:
                if len(kept_pool[op]) > r and len(kept) < CAP:
                    kept.append(kept_pool[op][r])
            r += 1
        for j, c in enumerate(kept):
            c["id"] = f"{case_id}-mech-{j:02d}"
        result["tasks"][case_id] = dict(
            n_candidates=len(checked),
            n_by_operator={op: sum(c["operator"] == op for c in checked) for op in OPS},
            n_non_equivalent={op: len(v) for op, v in kept_pool.items()},
            kept=[c["candidate_index"] for c in kept],
            candidates=checked)
        print(case_id, result["tasks"][case_id]["n_by_operator"], result["tasks"][case_id]["n_non_equivalent"],
              "kept", len(kept), [c["relation"] for c in kept])
    (HERE / "wrong_specs").mkdir(exist_ok=True)
    (HERE / "wrong_specs" / "mechanical.json").write_text(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
