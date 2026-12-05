"""Positive control: hand-checked scenarios per clause, judged by hand before running.

Each clause has one scenario that the requirement allows and one it forbids. Running this file checks that the
reference spec agrees (allowed: true, forbidden: false). If any check fails, the harness or schema is wrong.

Usage: uv run --with z3-solver python controls.py
"""
from __future__ import annotations

import json
import sys

import schema
import specs


def node(i, net, zone, prot=False):
    return dict(id=i, network=net, zone=zone, holds_protected=prot)


def link(i, a, b, iface="data", med="fiber", encs=()):
    return dict(id=i, ends=[a, b], interface=iface, medium=med, encryptors=list(encs))


TWO_SITES = dict(facilities=["F1", "F2"], suppliers=["S1", "S2"],
                 zones=[dict(id="Z1", kind="red", facility="F1"), dict(id="Z2", kind="red", facility="F2"),
                        dict(id="Z3", kind="black", facility="F1")])

CONTROLS = {
    "airgap": [
        # Allowed: two SL5 nodes linked; the external node is linked only to an "other" office node.
        ("allowed", dict(TWO_SITES, encryptors=[],
                         nodes=[node("N1", "sl5", "Z1"), node("N2", "sl5", "Z1"), node("N3", "other", "Z3"),
                                node("N4", "external", "Z3")],
                         links=[link("L1", "N1", "N2"), link("L2", "N3", "N4", med="copper")])),
        # Forbidden: SL5 node -> other node -> external node over a management wireless link (two hops).
        ("forbidden", dict(TWO_SITES, encryptors=[],
                           nodes=[node("N1", "sl5", "Z1"), node("N2", "other", "Z3"), node("N3", "external", "Z3")],
                           links=[link("L1", "N1", "N2", iface="management", med="wireless"),
                                  link("L2", "N2", "N3", med="copper")])),
    ],
    "dual_encryptors": [
        # Allowed: inter-facility SL5 link with two encryptors from different suppliers.
        ("allowed", dict(TWO_SITES, encryptors=[dict(id="Enc1", supplier="S1"), dict(id="Enc2", supplier="S2")],
                         nodes=[node("N1", "sl5", "Z1"), node("N2", "sl5", "Z2")],
                         links=[link("L1", "N1", "N2", encs=["Enc1", "Enc2"])])),
        # Forbidden: two encryptors, but both from supplier S1.
        ("forbidden", dict(TWO_SITES, encryptors=[dict(id="Enc1", supplier="S1"), dict(id="Enc2", supplier="S1")],
                           nodes=[node("N1", "sl5", "Z1"), node("N2", "sl5", "Z2")],
                           links=[link("L1", "N1", "N2", encs=["Enc1", "Enc2"])])),
    ],
    "black_zone": [
        # Allowed: the black-zone node is linked only to another black-zone node with no protected data.
        ("allowed", dict(TWO_SITES, encryptors=[],
                         nodes=[node("N1", "sl5", "Z1", True), node("N2", "other", "Z3"), node("N3", "other", "Z3")],
                         links=[link("L1", "N2", "N3", med="copper")])),
        # Forbidden: black-zone node reaches the protected node through an intermediate red-zone node.
        ("forbidden", dict(TWO_SITES, encryptors=[],
                           nodes=[node("N1", "sl5", "Z1", True), node("N2", "sl5", "Z1"), node("N3", "other", "Z3")],
                           links=[link("L1", "N1", "N2"), link("L2", "N2", "N3", iface="management")])),
    ],
}


def run() -> list[dict]:
    out = []
    for clause, items in CONTROLS.items():
        fn = specs.load_spec(specs.REFERENCE[clause])
        for label, val in items:
            truth = schema.evaluate(fn, schema.Instance.concrete(val))
            out.append(dict(clause=clause, label=label, reference_true=truth, pass_=truth == (label == "allowed")))
    return out


if __name__ == "__main__":
    res = run()
    print(json.dumps(res, indent=1))
    sys.exit(0 if all(r["pass_"] for r in res) else 1)
