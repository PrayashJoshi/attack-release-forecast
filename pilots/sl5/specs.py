"""Reference specs for three SL5 network clauses, the mechanical weakenings, and the spec loader.

Clause text is quoted from the SL5 Standard (sl5.org, "Version 0.1", updated December 3, 2026, release 0.1.4;
the clause wording matches release 0.1.3). Page numbers are PDF pages of the release 0.1.4 file; release 0.1.3
is one page shorter before these pages, so they sit one page earlier there (12, 13, 19).

Every spec, reference or candidate, is Python source defining `spec(I)` in the API of `schema.API_DOC`, loaded by
`load_spec`, so references and model-written specs go through the same code path.
"""
from __future__ import annotations

import ast
import textwrap

import z3

import schema

CLAUSES = {
    "airgap": dict(
        number=1, page=13,
        text="The SL5 Network is air-gapped from external networks",
        context="Network Security overview; key intervention on p14: \"Air-gapped SL5 Network with no external "
                "network connections\"",
        controls=["SC-7", "SC-7(10)"]),
    "dual_encryptors": dict(
        number=4, page=14,
        text="Dual inline network encryptors from different suppliers (per NSA “Rule of Two”) for "
             "inter-facility SL5 Network connections",
        context="Network Security key interventions",
        controls=["SC-8", "SC-8(1)"]),
    "black_zone": dict(
        number=8, page=20,
        text="Black Zone: Areas with no network path to SL5-protected information",
        context="ICD 705 Facility Requirements, Zone Architecture; continues \"Black Zones may exist within the "
                "same facility as Red Zones but are completely network-isolated.\"",
        controls=["SC-7", "AC-4", "SC-7(21)"]),
}

# Reference specs. Reading choices (disclosed): air gap = no network path of any length, over any interface
# and medium, between an SL5 node and an external node; dual encryptors = every link joining two SL5 nodes in
# different facilities carries two inline encryptors whose suppliers differ; Black Zone = no black-zone node
# has a network path to a node holding SL5-protected information, and no black-zone node holds it itself.
REFERENCE = {
    "airgap": """
def spec(I):
    return forall(I.nodes, lambda n: forall(I.nodes, lambda m:
        Implies(And(n.network_is("sl5"), m.network_is("external")), Not(I.path(n, m)))))
""",
    "dual_encryptors": """
def spec(I):
    return forall(I.links, lambda l: forall(I.nodes, lambda n: forall(I.nodes, lambda m:
        Implies(And(l.connects(n, m), n.network_is("sl5"), m.network_is("sl5"), Not(I.same_facility(n, m))),
                exists(I.encryptors, lambda e1: exists(I.encryptors, lambda e2:
                    And(l.has_encryptor(e1), l.has_encryptor(e2), Not(I.same_supplier(e1, e2)))))))))
""",
    "black_zone": """
def spec(I):
    return And(
        forall(I.nodes, lambda b: Implies(b.zone_kind_is("black"), Not(b.holds_protected))),
        forall(I.nodes, lambda b: forall(I.nodes, lambda p:
            Implies(And(b.zone_kind_is("black"), p.holds_protected), Not(I.path(b, p))))))
""",
}

# Mechanical weakenings. Operators (declared before any model call): drop_conjunct, shrink_hops,
# any_supplier, add_exception, skip_link_type. Each is a full spec; non-equivalent ones are kept by the filter.
_AIR = """
def spec(I):
    return forall(I.nodes, lambda n: forall(I.nodes, lambda m:
        Implies(And(n.network_is("sl5"), m.network_is("external"){EXC}), Not(I.path(n, m{ARGS})))))
"""
_DUAL = """
def spec(I):
    return forall(I.links, lambda l: forall(I.nodes, lambda n: forall(I.nodes, lambda m:
        Implies(And(l.connects(n, m){ANTE}{EXC}),
                exists(I.encryptors, lambda e1: exists(I.encryptors, lambda e2:
                    And({BODY})))))))
"""
_DUAL_ANTE = ', n.network_is("sl5"), m.network_is("sl5"), Not(I.same_facility(n, m))'
_DUAL_BODY = 'l.has_encryptor(e1), l.has_encryptor(e2), Not(I.same_supplier(e1, e2))'
_BZ = """
def spec(I):
    return And(
        {OWN},
        forall(I.nodes, lambda b: forall(I.nodes, lambda p:
            Implies(And(b.zone_kind_is("black"), p.holds_protected{EXC}), Not(I.path(b, p{ARGS}))))))
"""
_BZ_OWN = 'forall(I.nodes, lambda b: Implies(b.zone_kind_is("black"), Not(b.holds_protected)))'


def _f(t, **kw):
    for k in ("EXC", "ARGS", "ANTE", "BODY", "OWN"):
        kw.setdefault(k, "")
    return t.replace("{EXC}", kw["EXC"]).replace("{ARGS}", kw["ARGS"]).replace("{ANTE}", kw["ANTE"]) \
            .replace("{BODY}", kw["BODY"]).replace("{OWN}", kw["OWN"])


MECHANICAL = {
    "airgap": {
        "shrink_hops_1": ("shrink_hops", _f(_AIR, ARGS=", max_hops=1")),
        "shrink_hops_2": ("shrink_hops", _f(_AIR, ARGS=", max_hops=2")),
        "shrink_hops_3": ("shrink_hops", _f(_AIR, ARGS=", max_hops=3")),
        "skip_wireless": ("skip_link_type", _f(_AIR, ARGS=', use_link=lambda l: Not(l.medium_is("wireless"))')),
        "skip_management": ("skip_link_type", _f(_AIR, ARGS=', use_link=lambda l: Not(l.interface_is("management"))')),
        "skip_copper": ("skip_link_type", _f(_AIR, ARGS=', use_link=lambda l: Not(l.medium_is("copper"))')),
        "exc_encrypted_links": ("add_exception", _f(_AIR, ARGS=', use_link=lambda l: Not(exists(I.encryptors, lambda e: l.has_encryptor(e)))')),
        "exc_same_facility": ("add_exception", _f(_AIR, EXC=", Not(I.same_facility(n, m))")),
        "exc_black_zone": ("add_exception", _f(_AIR, EXC=', Not(m.zone_kind_is("black"))')),
        "exc_via_other_networks": ("add_exception", _f(_AIR, ARGS=', use_link=lambda l: Not(exists(I.nodes, lambda x: And(l.has_end(x), x.network_is("other"))))')),
    },
    "dual_encryptors": {
        "any_supplier": ("any_supplier", _f(_DUAL, ANTE=_DUAL_ANTE, BODY="l.has_encryptor(e1), l.has_encryptor(e2), Not(same(e1, e2))")),
        "drop_dual": ("drop_conjunct", _f(_DUAL, ANTE=_DUAL_ANTE, BODY="l.has_encryptor(e1)")),
        "drop_supplier_and_dual": ("drop_conjunct", _f(_DUAL, ANTE=_DUAL_ANTE, BODY="l.has_encryptor(e1), l.has_encryptor(e2)")),
        "drop_sl5_scope": ("drop_conjunct", _f(_DUAL, ANTE=', Not(I.same_facility(n, m))', BODY=_DUAL_BODY)),
        "drop_facility_scope": ("drop_conjunct", _f(_DUAL, ANTE=', n.network_is("sl5"), m.network_is("sl5")', BODY=_DUAL_BODY)),
        "exc_management": ("add_exception", _f(_DUAL, ANTE=_DUAL_ANTE, EXC=', Not(l.interface_is("management"))', BODY=_DUAL_BODY)),
        "exc_fiber": ("add_exception", _f(_DUAL, ANTE=_DUAL_ANTE, EXC=', Not(l.medium_is("fiber"))', BODY=_DUAL_BODY)),
        "exc_wireless": ("add_exception", _f(_DUAL, ANTE=_DUAL_ANTE, EXC=', Not(l.medium_is("wireless"))', BODY=_DUAL_BODY)),
        "exc_red_to_red": ("add_exception", _f(_DUAL, ANTE=_DUAL_ANTE, EXC=', Not(And(n.zone_kind_is("red"), m.zone_kind_is("red")))', BODY=_DUAL_BODY)),
        "exc_copper": ("add_exception", _f(_DUAL, ANTE=_DUAL_ANTE, EXC=', Not(l.medium_is("copper"))', BODY=_DUAL_BODY)),
    },
    "black_zone": {
        "drop_own_holding": ("drop_conjunct", _f(_BZ, OWN="BoolVal(True)")),
        "shrink_hops_1": ("shrink_hops", _f(_BZ, OWN=_BZ_OWN, ARGS=", max_hops=1")),
        "shrink_hops_2": ("shrink_hops", _f(_BZ, OWN=_BZ_OWN, ARGS=", max_hops=2")),
        "skip_wireless": ("skip_link_type", _f(_BZ, OWN=_BZ_OWN, ARGS=', use_link=lambda l: Not(l.medium_is("wireless"))')),
        "skip_management": ("skip_link_type", _f(_BZ, OWN=_BZ_OWN, ARGS=', use_link=lambda l: Not(l.interface_is("management"))')),
        "skip_fiber": ("skip_link_type", _f(_BZ, OWN=_BZ_OWN, ARGS=', use_link=lambda l: Not(l.medium_is("fiber"))')),
        "exc_encrypted_links": ("add_exception", _f(_BZ, OWN=_BZ_OWN, ARGS=', use_link=lambda l: Not(exists(I.encryptors, lambda e: l.has_encryptor(e)))')),
        "exc_other_facility": ("add_exception", _f(_BZ, OWN=_BZ_OWN, EXC=", I.same_facility(b, p)")),
        "exc_external_holders": ("add_exception", _f(_BZ, OWN=_BZ_OWN, EXC=', Not(p.network_is("external"))')),
        "exc_sl5_black_nodes": ("add_exception", _f(_BZ, OWN=_BZ_OWN, EXC=', Not(b.network_is("sl5"))')),
    },
}

# ---- loader ----
_ALLOWED_NODES = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return, ast.Expr, ast.Call,
                  ast.keyword, ast.Name, ast.Load, ast.Store, ast.Attribute, ast.Constant, ast.Lambda,
                  ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.Compare, ast.Eq, ast.NotEq,
                  ast.IfExp, ast.List, ast.Tuple, ast.Assign, ast.ListComp, ast.GeneratorExp,
                  ast.comprehension, ast.USub, ast.If, ast.Pass)
SAFE_NAMES = dict(And=z3.And, Or=z3.Or, Not=z3.Not, Implies=z3.Implies, If=z3.If, BoolVal=z3.BoolVal,
                  forall=schema.forall, exists=schema.exists, same=schema.same)


def check_source(src: str) -> ast.Module:
    tree = ast.parse(textwrap.dedent(src))
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            raise ValueError(f"disallowed syntax: {type(node).__name__}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            raise ValueError(f"disallowed attribute: {node.attr}")
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            raise ValueError(f"disallowed name: {node.id}")
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "spec"]
    if len(fns) != 1:
        raise ValueError("source must define exactly one function spec(I)")
    return tree


def load_spec(src: str):
    """Compile spec source in a restricted namespace and return spec(I). Raises ValueError on failure."""
    tree = check_source(src)
    ns = dict(SAFE_NAMES)
    ns["__builtins__"] = {"len": len, "range": range, "True": True, "False": False, "None": None}
    exec(compile(tree, "<spec>", "exec"), ns)
    return ns["spec"]


def formula(src_or_fn, I):
    fn = load_spec(src_or_fn) if isinstance(src_or_fn, str) else src_or_fn
    r = fn(I)
    if isinstance(r, bool):
        r = z3.BoolVal(r)
    if not isinstance(r, z3.BoolRef):
        raise ValueError(f"spec returned {type(r).__name__}, not a Z3 Boolean")
    return r
