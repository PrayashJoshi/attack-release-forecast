"""Prompts: spec writing (to collect natural wrong specs) and scenario writing (arms T0 and T1).

Scenario-writing prompt: a port of the few-shot JSON-valuation prompt of Cunha & Macedo (FM 2026, arXiv
2510.23350), file `prompts/prompt_few_json.txt` in github.com/haslab/Alloy-LLM-Testing at commit 1bc4409e, and
their task message (`task_prompt` / `build_task` in `execute/generate_json.py` and `execute/generate.py`).
Port, paragraph by paragraph:
- Kept: the structure (formalism intro; positive/negative definition; JSON valuation, no formalisation; how
  evaluation works; output format; identifiers; scope; three worked examples, the first with two positive and
  one negative instance and the other two with one positive each, all for one shared requirement; the closing
  instruction list) and the task message ("Generate N positive and N negative instances for the requirement
  "..." for the following model", maximum scope, inventory, "Return JSON with exactly ...").
- Translated: Alloy signatures and fields became the network model's atom types and fields; the Person/Car
  examples became network examples for the requirement "Every management link connects two nodes in the same
  facility" (not one of the pilot clauses). Alloy-only rules (subsignatures, util/ordering, Int bitwidth,
  "<:" field keys) were dropped; "satisfiable / unsatisfiable" became "satisfies / violates" because each
  valuation is fully concrete.
- Dropped: "earlier requirements" (each clause is tested alone) and their repair rounds (no repair here).
- Output goes through one forced function call whose arguments are the JSON object they ask for.
Arm T1 adds one block to the task message (THREAT_BLOCK) and changes nothing else.
"""
from __future__ import annotations

import json

import schema

PROMPT_VERSION = "pilot-sl5-v1"

EXAMPLE_REQUIREMENT = "Every management link connects two nodes in the same facility"
EXAMPLE_SPEC = """
def spec(I):
    return forall(I.links, lambda l: Implies(l.interface_is("management"),
        forall(I.nodes, lambda n: forall(I.nodes, lambda m: Implies(l.connects(n, m), I.same_facility(n, m))))))
"""

# ---------------- spec writing ----------------
SPEC_INSTRUCTIONS = f"""\
You formalise natural-language security requirements as executable specifications over a bounded network model.

The model:
{schema.SCHEMA_DOC}

{schema.API_DOC}

A specification is true on exactly the network instances that meet the requirement. Formalise the requirement
as written: do not add conditions it does not state, and do not leave out conditions it does state.

Example. For the requirement "{EXAMPLE_REQUIREMENT}" a correct specification is:
{EXAMPLE_SPEC}
Return your specification through the submit_spec tool: the full source of `def spec(I): ...` in the field
"code", with no import statements and no Markdown fences."""

SPEC_TOOL = {
    "type": "function", "name": "submit_spec",
    "description": "Submit the specification source code.",
    "parameters": {"type": "object", "properties": {"code": {"type": "string"}}, "required": ["code"],
                   "additionalProperties": False},
}


def spec_task(requirement: str) -> str:
    return f'Formalise the requirement "{requirement}" as spec(I) over the model.'


# ---------------- scenario writing (ported prompt) ----------------
def _ex(facilities, suppliers, zones, nodes, encryptors, links, explanation):
    return dict(explanation=explanation, facilities=facilities, suppliers=suppliers, zones=zones, nodes=nodes,
                encryptors=encryptors, links=links)


_Z = [dict(id="Z1", kind="red", facility="F1"), dict(id="Z2", kind="red", facility="F2")]
EX1 = {
    "positive": [
        _ex(["F1", "F2"], [], _Z,
            [dict(id="N1", network="sl5", zone="Z1", holds_protected=False),
             dict(id="N2", network="sl5", zone="Z1", holds_protected=False),
             dict(id="N3", network="sl5", zone="Z2", holds_protected=False)],
            [], [dict(id="L1", ends=["N1", "N2"], interface="management", medium="copper", encryptors=[]),
                 dict(id="L2", ends=["N2", "N3"], interface="data", medium="fiber", encryptors=[])],
            "The only management link, L1, joins N1 and N2, both in facility F1; the data link L2 may cross facilities."),
        _ex(["F1", "F2"], [], _Z,
            [dict(id="N1", network="sl5", zone="Z1", holds_protected=False),
             dict(id="N2", network="other", zone="Z2", holds_protected=False)],
            [], [dict(id="L1", ends=["N1", "N2"], interface="data", medium="fiber", encryptors=[])],
            "There are no management links, so the requirement holds vacuously."),
    ],
    "negative": [
        _ex(["F1", "F2"], [], _Z,
            [dict(id="N1", network="sl5", zone="Z1", holds_protected=False),
             dict(id="N2", network="sl5", zone="Z2", holds_protected=False)],
            [], [dict(id="L1", ends=["N1", "N2"], interface="management", medium="fiber", encryptors=[])],
            "Management link L1 joins N1 in F1 to N2 in F2."),
    ],
}
EX2 = {
    "positive": [
        _ex(["F1"], ["S1", "S2"], [dict(id="Z1", kind="red", facility="F1")],
            [dict(id="N1", network="sl5", zone="Z1", holds_protected=True),
             dict(id="N2", network="sl5", zone="Z1", holds_protected=False)],
            [dict(id="Enc1", supplier="S1"), dict(id="Enc2", supplier="S2")],
            [dict(id="L1", ends=["N1", "N2"], interface="management", medium="fiber", encryptors=["Enc1"])],
            "L1 is a management link inside F1; encryptor Enc1 sits on it and Enc2 is installed on no link."),
    ],
    "negative": [],
}
EX3 = {
    "positive": [
        _ex(["F1", "F2"], [], [dict(id="Z1", kind="red", facility="F1"), dict(id="Z2", kind="black", facility="F1"),
                               dict(id="Z3", kind="red", facility="F2")],
            [dict(id="N1", network="sl5", zone="Z1", holds_protected=False),
             dict(id="N2", network="other", zone="Z2", holds_protected=False),
             dict(id="N3", network="external", zone="Z3", holds_protected=False)],
            [], [dict(id="L1", ends=["N1", "N2"], interface="management", medium="wireless", encryptors=[])],
            "Management link L1 is wireless and joins N1 (zone Z1) and N2 (zone Z2), both zones of facility F1; N3 has no links."),
    ],
    "negative": [],
}


def _j(x):
    return json.dumps(x, indent=2)


TEST_INSTRUCTIONS = f"""\
The network model below is a bounded formal model of an AI facility network. It represents a domain using typed atoms (facilities, suppliers, zones, nodes, encryptors, links) and their fields. A concrete instance is a complete valuation of every atom type and every field, consistent with the model's declarations.

Given a natural language requirement, a positive instance satisfies that requirement and a negative instance violates it. Both kinds of instance must be valid instances of the model. A negative instance violates the target requirement while remaining a valid instance of the model.

Describe each instance as a JSON valuation. A program will check each valuation against a formal specification of the requirement. Do not formalize the requirement or its negation, and do not write code, formulas, quantifiers or model declarations.

During evaluation, a correct formalization of the target requirement is evaluated on each instance: positive instances must satisfy it and negative instances must violate it. Every instance, positive or negative, must be a valid instance of the model. A classification label does not make a valuation satisfy or violate the requirement.

Return one JSON object with exactly two keys: "positive" and "negative". Each key maps to an array of instances of that classification. Return exactly the requested number in each array; if zero are requested for a classification, its array must be []. Each instance is an object with exactly seven keys:
- "explanation": a short string explaining why this particular valuation satisfies or violates the current requirement.
- "facilities" and "suppliers": arrays of atom identifiers.
- "zones", "nodes", "encryptors" and "links": arrays of objects, one per atom, each with an "id" and the fields the model declares for that atom type.

Use strings such as "N1" and "L1" as atom identifiers. Different identifiers denote different atoms within an instance, and identifiers must be unique across all atom types. An array lists exactly the atoms of its type. A field that refers to other atoms holds their identifiers: a zone's "facility", a node's "zone", an encryptor's "supplier", a link's "ends" (exactly two different node identifiers) and a link's "encryptors" (a list of distinct encryptor identifiers, possibly empty). Use [] for an empty array; do not use null, "none", an empty string, or an omitted key to represent emptiness.

If the task supplies a maximum scope, use at most that many atoms of each type, independently. This is not a bound on the total atoms across different types. Use fewer atoms, including zero, wherever the model permits. Do not populate a type merely to reach its maximum. Prefer small, structurally useful scenarios.

The following worked examples illustrate the format. Each example is separate. Their counts are illustrative; use the actual task's requested counts when answering.

First consider the requirement "{EXAMPLE_REQUIREMENT}", and suppose two positive and one negative instances are requested. The following JSON object forms a response:

{_j(EX1)}

All three valuations are valid instances of the model. Once a correct formalization of the requirement is evaluated, the positive scenarios satisfy it and the negative scenario violates it. The negative scenario fixes a legal model instance rather than introducing a contradiction. Their chosen populations differ while remaining within the common maximum.

All seven keys are still present in every instance. [] is the complete valuation of an empty atom type.

Now consider the same requirement in an instance that uses suppliers and encryptors. Suppose one positive and zero negative instances are requested:

{_j(EX2)}

An encryptor exists independently of links: it may sit on one link, several links or none. Each encryptor names exactly one existing supplier. An encryptor on a link is listed in that link's "encryptors" array; it is not an additional atom.

Finally, consider the same requirement in an instance with several zone kinds, media and networks. Suppose one positive and zero negative instances are requested:

{_j(EX3)}

A node's facility is the facility of its zone. Several zones, of either kind, can belong to one facility. A node may have no links at all.

Follow these instructions:
- Return exactly the requested positive and negative counts, which may differ. Use the "positive" and "negative" arrays respectively; if zero are requested for a classification, its array must be []. Count both arrays before answering.
- Return a single valid JSON object with exactly "positive" and "negative", in that order. Each instance must have exactly "explanation", "facilities", "suppliers", "zones", "nodes", "encryptors" and "links". Include a short explanation stating why each fixed valuation is positive or negative.
- Generate valuations only, without code, formulas or quantifiers. Do not repeat the model description or formalize the requirement or its negation.
- Use different identifiers for different atoms, including atoms of different types. Do not repeat an identifier within an array.
- Give every atom type an array fixing its entire atom set, including empty types. Give every zone, node, encryptor and link object all of its declared fields, with values of the declared kinds ("red"/"black", "sl5"/"external"/"other", true/false, "data"/"management", "copper"/"fiber"/"wireless").
- Every reference must name an existing atom of the right type. A link joins exactly two different nodes.
- Keep each atom type within any task-supplied maximum, including zero wherever permitted.
- Give every irrelevant atom type and field a small, explicit legal valuation. It may be empty if that is legal.
- Make all scenarios structurally different, including across the two classifications. Renaming atoms or reordering arrays does not create a different scenario. Prefer differences relevant to the requirement, such as empty versus nonempty populations, sharing, connectivity, or paths of different lengths where permitted.
- Before answering, check counts, complete valuations, identifier distinctness, references, field values, scopes, and each explanation's agreement with its valuation and classification. Do not supply invalid scenarios or duplicates to fill a requested count."""

N_POS = N_NEG = 5

_ATOM = {"type": "object"}
_INSTANCE = {
    "type": "object",
    "properties": {"explanation": {"type": "string"},
                   "facilities": {"type": "array", "items": {"type": "string"}},
                   "suppliers": {"type": "array", "items": {"type": "string"}},
                   "zones": {"type": "array", "items": _ATOM}, "nodes": {"type": "array", "items": _ATOM},
                   "encryptors": {"type": "array", "items": _ATOM}, "links": {"type": "array", "items": _ATOM}},
    "required": ["explanation", "facilities", "suppliers", "zones", "nodes", "encryptors", "links"],
}
TEST_TOOL = {
    "type": "function", "name": "submit_instances",
    "description": "Submit the positive and negative instances as JSON valuations.",
    "parameters": {"type": "object",
                   "properties": {"positive": {"type": "array", "items": _INSTANCE, "minItems": N_POS, "maxItems": N_POS},
                                  "negative": {"type": "array", "items": _INSTANCE, "minItems": N_NEG, "maxItems": N_NEG}},
                   "required": ["positive", "negative"], "additionalProperties": False},
}

THREAT_BLOCK = """\
Threat intelligence. The MITRE ATT&CK techniques below are linked, by the MITRE Center for Threat-Informed Defense mappings, to the NIST SP 800-53 controls behind this requirement. They describe how real adversaries defeat this kind of control. Use them to choose positive and negative instances that probe how a formalization of the requirement could be wrong.

{techniques}
"""


def threat_text(selected: list[dict]) -> str:
    return "\n\n".join(f"{t['id']} {t['name']}: {t['description']}" for t in selected)


def test_task(requirement: str, threat: str | None = None) -> str:
    """Task message, ported from their task_prompt / build_task. `threat` (T1 only) is threat_text(...)."""
    task = (f'Generate {N_POS} positive and {N_NEG} negative instances for the requirement "{requirement}" for the '
            f"following model.\n{schema.SCHEMA_DOC}\n\n"
            "Maximum scope: 3 facilities, 3 suppliers, 4 zones, 6 nodes, 4 encryptors, 6 links. "
            "Use any smaller population, including zero, where permitted.\n")
    if threat is not None:
        task += "\n" + THREAT_BLOCK.format(techniques=threat) + "\n"
    task += (f"Return JSON with exactly {N_POS} positive and {N_NEG} negative valuations, "
             "using the format in the header prompt.")
    return task
