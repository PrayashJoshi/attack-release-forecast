"""Solver checks over the bounded symbolic instance: equivalence, weaker / stronger, one-swap bundle, vacuity."""
from __future__ import annotations

import functools

import z3

import schema
import specs

TIMEOUT_MS = 120_000


@functools.lru_cache(maxsize=1)
def sym():
    return schema.Instance.symbolic()


def _sat(*fs):
    s = z3.Solver()
    s.set("timeout", TIMEOUT_MS)
    s.add(*sym().wf)
    s.add(*fs)
    r = s.check()
    if r == z3.unknown:
        raise TimeoutError("solver returned unknown")
    return r == z3.sat


def relation(fa, fb) -> str:
    """Relation of formula fa to fb over schema instances: equivalent, weaker (fb implies fa), stronger, incomparable."""
    a_not_b = _sat(fa, z3.Not(fb))
    b_not_a = _sat(fb, z3.Not(fa))
    if not a_not_b and not b_not_a:
        return "equivalent"
    if a_not_b and not b_not_a:
        return "weaker"
    if b_not_a and not a_not_b:
        return "stronger"
    return "incomparable"


def ref_formula(clause):
    return specs.formula(specs.REFERENCE[clause], sym())


def classify(clause, src) -> dict:
    """Standalone relation to the clause's reference, one-swap bundle relation (candidate plus the other
    clauses' references, against all three references), and vacuity (true on every instance or on none)."""
    I = sym()
    f = specs.formula(src, I)
    ref = ref_formula(clause)
    others = [ref_formula(c) for c in specs.REFERENCE if c != clause]
    out = dict(standalone=relation(f, ref), bundle=relation(z3.And(f, *others), z3.And(ref, *others)))
    out["vacuous_true"] = not _sat(z3.Not(f))
    out["unsatisfiable"] = not _sat(f)
    return out


def equivalent(fa, fb) -> bool:
    return relation(fa, fb) == "equivalent"
