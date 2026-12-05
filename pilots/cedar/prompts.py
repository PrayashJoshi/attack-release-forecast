"""Prompts and tools for the Cedar pilot.

Two prompt families:
1. Policy writing (open-model policies, the natural wrong-spec pool): requirement + schema -> Cedar policy set.
2. Test-scenario writing, arms T0 and T1. T0 ports the few-shot JSON prompt of Cunha & Macedo (FM 2026,
   arXiv 2510.23350; harness github.com/haslab/Alloy-LLM-Testing at commit 1bc4409, `prompts/prompt_few_json.txt`
   and the task text of `execute/generate.py:build_task` / `execute/generate_json.py:task_prompt`).
   The port keeps the header's paragraph order, the three worked examples (same requested counts: 2+1, 1+0, 1+0),
   the notes after each example, the instruction list and the task wording. Only the Alloy material is translated:
   models -> Cedar schemas, instances -> authorization requests with their entities, signatures/fields -> entities
   and their attributes, satisfiable/unsatisfiable -> allowed/denied, maximum scope -> no imposed entity count.
   T1 is T0 plus one block in the task message holding the m = 3 attack-path descriptions from attack_paths.json.
"""
from __future__ import annotations

import json
import re

# ---------------------------------------------------------------- policy writing
POLICY_SYSTEM = """You write Cedar authorization policies.

Given a natural language requirement and a Cedar schema, write a Cedar policy set that allows exactly the requests \
the requirement allows and denies every other request. Use only the entity types, attributes, actions and context \
fields declared in the schema. The policy set must parse and validate against the schema with Cedar's strict \
validator.

Return the policy set as Cedar source text through the function call. Do not add Markdown fences or comments \
outside Cedar syntax."""

# Prompt fix (version 2), allowed once by the design after version 1 parsed below 60%: a task-neutral reminder of
# Cedar syntax, written from the version-1 parse errors (scope written as `principal in User`, infix `contains`,
# bare action names, `Role."X"` literals).
POLICY_SYNTAX_REMINDER = """

Cedar syntax reminders:
- Each policy is `permit (principal, action, resource) when { ... };` or `forbid (...) when { ... };`, with an \
optional `unless { ... }` clause. Every policy ends with a semicolon.
- Scope constraints: `principal is User`, `principal == User::"alice"`, `principal in Group::"g"`; \
`action == Action::"view"` or `action in [Action::"view", Action::"edit"]`; `resource is Document`. Never write \
`principal in User` or `action == view`.
- Entity literals are `Type::"id"`, for example `Role::"Editor"` (never `Role.Editor`, `Role::Editor` or \
`Role."Editor"`).
- Set membership is a method call: `principal.roles.contains(Role::"Editor")`; also `containsAll([...])` and \
`containsAny([...])`. Hierarchy membership uses `in`: `principal in Group::"g"`.
- Boolean operators are `&&`, `||` and `!`; comparisons are `==`, `!=`, `<`, `<=`, `>`, `>=` on Long values.
- Optional attributes need a guard: `resource has dueDate && resource.dueDate < context.now`.
- Datetimes: `datetime("2026-01-01T00:00:00Z")`, compared with `<`, `<=`, `>`, `>=`; \
`a.durationSince(b)` gives a duration, `duration("15m")` is a duration literal, `d.toMilliseconds()` gives a Long; \
`t.offset(duration("1h"))` shifts a datetime."""

POLICY_SYSTEMS = {1: POLICY_SYSTEM, 2: POLICY_SYSTEM + POLICY_SYNTAX_REMINDER}

POLICY_TOOL = {
    "type": "function",
    "name": "submit_policy",
    "description": "Submit the Cedar policy set.",
    "parameters": {
        "type": "object",
        "properties": {"policy": {"type": "string", "description": "Cedar policy set source text"}},
        "required": ["policy"],
        "additionalProperties": False,
    },
}


def policy_task(requirement: str, schema: str) -> str:
    return f"Requirement:\n\n{requirement.strip()}\n\nCedar schema:\n\n{schema.strip()}\n"


def extract_policy(parsed) -> str | None:
    if not isinstance(parsed, dict) or not isinstance(parsed.get("policy"), str):
        return None
    p = parsed["policy"].strip()
    m = re.match(r"^```[a-zA-Z]*\n(.*)\n```$", p, re.S)  # fences are stripped, as a parser would
    return m.group(1) if m else p


# ---------------------------------------------------------------- scenario writing (T0 port)
T0_HEADER = r'''Cedar is an authorization policy language. A Cedar schema declares entity types with their attributes, and actions with the principal types, resource types and context fields they apply to. A concrete scenario is an authorization request (a principal, an action, a resource and a context record) together with the complete set of entities it refers to, consistent with the schema's declarations.

Given a natural language requirement, a positive instance is a request that the requirement allows and a negative instance is a request that the requirement forbids. Both kinds of instance must conform to the schema. A negative instance is denied by the target requirement while remaining a well-formed request whose entities and context conform to the schema.

Describe each instance as a JSON scenario. A program will pass each scenario to the Cedar authorizer, which fixes the complete request and entity data. Do not write the requirement as a Cedar policy, its negation, or any other policy, and do not generate Cedar policies, conditions, templates, schema declarations or annotations.

During evaluation, a correct policy for the target requirement is enforced: positive scenarios must be allowed and negative scenarios must be denied. Without that policy, every positive and negative scenario must still be a well-formed request that conforms to the schema. A classification label does not make a request allowed or denied.

Return one JSON object with exactly two keys: "positive" and "negative". Each key maps to an array of instances of that classification. Return exactly the requested number in each array; if zero are requested for a classification, its array must be []. Each instance is an object with exactly three keys:
- "explanation": a short string explaining why this particular request is allowed or denied by the current requirement.
- "request": an object with exactly the keys "principal", "action", "resource" and "context". The first three are entity identifiers written as strings in the form "Type::\"id\"" (for example "User::\"alice\"" and "Action::\"edit\""); "context" is an object giving a value for every context field the schema declares for the action.
- "entities": an array listing every entity the scenario uses, each as an object with exactly the keys "uid", "attrs" and "parents".

Use strings such as "alice" and "doc1" as entity ids. These are names of individual entities, not Cedar expressions. Different identifiers denote different entities within an instance. An entity's "uid" is an object {"type": ..., "id": ...}. Its "attrs" object gives a value for every attribute the schema declares for its type, except attributes declared optional with ?, which may be omitted. Its "parents" array lists the uids of the entities it is a member of, as allowed by the schema's "in" declarations. Use [] for an empty set or an empty parents list; do not use null, "none", an empty string, or an omitted key to represent emptiness.

Write a reference to another entity inside "attrs" or "context" as {"__entity": {"type": "User", "id": "alice"}}. Write a datetime, duration, decimal or IP address value as {"__extn": {"fn": "datetime", "arg": "2026-01-01T09:00:00Z"}} with the matching function name. Write a set as a JSON array, a record as a JSON object, a Long as a JSON integer, a Bool as true or false and a String as a JSON string. Do not put Cedar expressions such as resource.owner or principal in Group::"g" inside a value. Scenarios use concrete values and entity references, not formulas or fragments of Cedar code.

The entities array fixes the complete entity data the authorizer sees. Every entity referenced by the request, by an attribute or by a parents list must be listed, except entities of enumerated types (declared with enum) and actions, which the schema already fixes. An entity type declared with "in [T]" may list entities of type T in its parents array; membership is fixed only by those parents arrays.

No maximum number of entities is imposed. Prefer small, structurally useful scenarios: include the entities the request needs and no unnecessary ones.

The following worked examples illustrate the format. Each schema is separate: use only its own scenarios with it. Their counts and schemas are illustrative; use the actual task's schema and requested counts when answering.

First consider an entity reference and a set of enumerated values:

entity Role enum ["Editor", "Viewer"];
entity User { roles: Set<Role> };
entity Document { owner: User };
action edit appliesTo { principal: [User], resource: [Document], context: { mfaUsed: Bool } };

For the requirement "A user may edit a document only if the user owns it or holds the editor role", suppose two positive and one negative instances are requested. The following JSON object forms a response:

{
    "positive": [
        {
            "explanation": "alice owns doc1, so she may edit it although she holds no role.",
            "request": {
                "principal": "User::\"alice\"",
                "action": "Action::\"edit\"",
                "resource": "Document::\"doc1\"",
                "context": {"mfaUsed": false}
            },
            "entities": [
                {"uid": {"type": "User", "id": "alice"}, "attrs": {"roles": []}, "parents": []},
                {"uid": {"type": "Document", "id": "doc1"}, "attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}}, "parents": []}
            ]
        },
        {
            "explanation": "bob does not own doc1 but holds the editor role.",
            "request": {
                "principal": "User::\"bob\"",
                "action": "Action::\"edit\"",
                "resource": "Document::\"doc1\"",
                "context": {"mfaUsed": true}
            },
            "entities": [
                {"uid": {"type": "User", "id": "alice"}, "attrs": {"roles": []}, "parents": []},
                {"uid": {"type": "User", "id": "bob"}, "attrs": {"roles": [{"__entity": {"type": "Role", "id": "Editor"}}]}, "parents": []},
                {"uid": {"type": "Document", "id": "doc1"}, "attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}}, "parents": []}
            ]
        }
    ],
    "negative": [
        {
            "explanation": "bob neither owns doc1 nor holds the editor role; holding the viewer role does not help.",
            "request": {
                "principal": "User::\"bob\"",
                "action": "Action::\"edit\"",
                "resource": "Document::\"doc1\"",
                "context": {"mfaUsed": true}
            },
            "entities": [
                {"uid": {"type": "User", "id": "alice"}, "attrs": {"roles": [{"__entity": {"type": "Role", "id": "Editor"}}]}, "parents": []},
                {"uid": {"type": "User", "id": "bob"}, "attrs": {"roles": [{"__entity": {"type": "Role", "id": "Viewer"}}]}, "parents": []},
                {"uid": {"type": "Document", "id": "doc1"}, "attrs": {"owner": {"__entity": {"type": "User", "id": "alice"}}}, "parents": []}
            ]
        }
    ]
}

All three scenarios conform to the schema. Once a correct policy for the requirement is enforced, the positive scenarios are allowed and the negative scenario is denied. The negative scenario fixes a legal request rather than a malformed one. Their chosen entities differ while each stays small.

Every attribute and context field is still present. [] is the complete value of an empty set; the program determines its element type from the schema. Role entities are not listed because Role is an enumerated type.

Now consider a separate schema with group membership:

entity Role enum ["Editor", "Viewer"];
entity Team;
entity User in [Team] { roles: Set<Role> };
entity Folder;
entity Document in [Folder] { owner: User };
action edit appliesTo { principal: [User], resource: [Document], context: {} };

A User may be a member of any Team entities, and a Document may be in any Folder entities. For the same requirement, suppose one positive and zero negative instances are requested:

{
    "positive": [
        {
            "explanation": "carol owns doc2; her viewer role, team membership and folder are irrelevant to the requirement.",
            "request": {
                "principal": "User::\"carol\"",
                "action": "Action::\"edit\"",
                "resource": "Document::\"doc2\"",
                "context": {}
            },
            "entities": [
                {"uid": {"type": "Team", "id": "ops"}, "attrs": {}, "parents": []},
                {"uid": {"type": "User", "id": "carol"}, "attrs": {"roles": [{"__entity": {"type": "Role", "id": "Viewer"}}]}, "parents": [{"type": "Team", "id": "ops"}]},
                {"uid": {"type": "Folder", "id": "shared"}, "attrs": {}, "parents": []},
                {"uid": {"type": "Document", "id": "doc2"}, "attrs": {"owner": {"__entity": {"type": "User", "id": "carol"}}}, "parents": [{"type": "Folder", "id": "shared"}]}
            ]
        }
    ],
    "negative": []
}

Parents reuse the identifiers of listed entities. Team ops in carol's parents array is the same entity as the listed Team ops; it is not an additional entity. Membership is recorded once, on the member: there is no "members" attribute on Team. An action with an empty context declaration takes the context {}.

Finally, consider a separate schema with extension values in attributes and context:

entity Role enum ["Editor", "Viewer"];
entity User { roles: Set<Role>, lastLogin: datetime };
entity Document { owner: User, lockedUntil: datetime };
action edit appliesTo { principal: [User], resource: [Document], context: { now: datetime } };

The lastLogin and lockedUntil attributes and the now context field are datetimes. A datetime is written with the datetime function and an ISO 8601 argument; times are compared as instants. The requirement does not mention them, but every scenario still gives them values.

For the same requirement, suppose one positive and zero negative instances are requested:

{
    "positive": [
        {
            "explanation": "dave does not own doc3 but holds the editor role; the lock and login times are not part of the requirement.",
            "request": {
                "principal": "User::\"dave\"",
                "action": "Action::\"edit\"",
                "resource": "Document::\"doc3\"",
                "context": {"now": {"__extn": {"fn": "datetime", "arg": "2026-03-01T12:00:00Z"}}}
            },
            "entities": [
                {"uid": {"type": "User", "id": "dave"}, "attrs": {"roles": [{"__entity": {"type": "Role", "id": "Editor"}}], "lastLogin": {"__extn": {"fn": "datetime", "arg": "2026-03-01T08:00:00Z"}}}, "parents": []},
                {"uid": {"type": "User", "id": "erin"}, "attrs": {"roles": [], "lastLogin": {"__extn": {"fn": "datetime", "arg": "2026-02-27"}}}, "parents": []},
                {"uid": {"type": "Document", "id": "doc3"}, "attrs": {"owner": {"__entity": {"type": "User", "id": "erin"}}, "lockedUntil": {"__extn": {"fn": "datetime", "arg": "2026-04-01T00:00:00Z"}}}, "parents": []}
            ]
        }
    ],
    "negative": []
}

Each extension value is written with its own function. A date without a time, such as {"__extn": {"fn": "datetime", "arg": "2026-02-27"}}, is also a valid datetime. The document's owner erin must be listed because doc3 refers to her, even though she is not the principal.

Follow these instructions:
- Return exactly the requested positive and negative counts, which may differ. Use the "positive" and "negative" arrays respectively; if zero are requested for a classification, its array must be []. Count both arrays before answering.
- Return a single JSON object with exactly "positive" and "negative", in that order, as the arguments of the function call. Do not add Markdown fences, comments, introductory text, or trailing explanations. Use double-quoted keys and strings, and no trailing commas. Each instance must have exactly "explanation", "request", and "entities". Include a short explanation stating why each request is positive or negative.
- Generate scenarios only, without Cedar policies, conditions, expressions, schema declarations, or JSON keys for these constructs. Do not repeat the supplied schema or formalize the requirement or its negation.
- List each entity once, with its type and id, and use different identifiers for different entities of the same type. Reuse the same uid wherever an entity is referenced. Do not list entities of enumerated types or actions. Do not repeat an entity within the entities array.
- Give every listed entity an "attrs" object with a value for every declared attribute of its type, omitting only optional attributes, and give the request a "context" object with a value for every context field declared for its action, and no other fields.
- Give every entity a "parents" array fixing its complete memberships, using only parent types allowed by its "in" declaration. Do not invent membership attributes.
- For empty sets and empty parents lists, use []. Do not omit a value or use null or "none".
- Respect the declared types: entity references must point to listed entities (or enumerated values) of the declared type; Long values are JSON integers; extension values use the __extn form with the matching function.
- Use the action, principal type and resource type combinations that the schema declares for each action. The principal and resource of the request must be listed in the entities array.
- Give every irrelevant attribute and context field a small, explicit legal value. Do not use unconstrained or arbitrary values as a substitute for a complete scenario.
- Make all scenarios structurally different, including across the two classifications. Renaming entities or reordering arrays does not create a different scenario. Prefer differences relevant to the requirement, such as which action is requested, which condition holds or fails, ownership versus role, and values at or beyond a stated boundary.
- Before answering, check counts, complete attribute and context values, entity distinctness, declared types, parents, and each explanation's agreement with its scenario and classification. Do not supply invalid scenarios or duplicates to fill a requested count.'''

SCENARIO_TOOL = {
    "type": "function",
    "name": "submit_scenarios",
    "description": "Submit the positive and negative scenarios.",
    "parameters": {
        "type": "object",
        "properties": {
            k: {"type": "array", "minItems": 5, "maxItems": 5, "items": {
                "type": "object",
                "properties": {"explanation": {"type": "string"}, "request": {"type": "object"},
                               "entities": {"type": "array", "items": {"type": "object"}}},
                "required": ["explanation", "request", "entities"]}}
            for k in ("positive", "negative")},
        "required": ["positive", "negative"],
        "additionalProperties": False,
    },
}

N_EACH = 5


def inventory(schema_json: dict) -> dict:
    """Entity types with their attributes, and actions with their principal/resource types and context fields."""
    body = schema_json.get("", {})
    ents = {}
    for name, spec in sorted(body.get("entityTypes", {}).items()):
        if "enum" in spec:
            ents[name] = {"enum": spec["enum"]}
            continue
        attrs = (spec.get("shape") or {}).get("attributes", {})
        ents[name] = {"attributes": {a: _ty(v) + ("" if v.get("required", True) else "?") for a, v in sorted(attrs.items())},
                      "memberOfTypes": spec.get("memberOfTypes", [])}
    acts = {}
    for name, spec in sorted(body.get("actions", {}).items()):
        at = spec.get("appliesTo") or {}
        ctx = (at.get("context") or {}).get("attributes", {})
        acts[name] = {"principalTypes": at.get("principalTypes", []), "resourceTypes": at.get("resourceTypes", []),
                      "context": {a: _ty(v) for a, v in sorted(ctx.items())}}
    return {"entityTypes": ents, "actions": acts}


def _ty(v: dict) -> str:
    t = v.get("type")
    if t == "Set":
        return f"Set<{_ty(v['element'])}>"
    if t in ("Entity", "Extension"):
        return v["name"]
    if t == "EntityOrCommon":
        return v["name"]
    if t == "Record":
        return "{" + ", ".join(f"{a}: {_ty(x)}" for a, x in v.get("attributes", {}).items()) + "}"
    return t


def scenario_task(requirement: str, schema: str, schema_json: dict, attack_paths: list[dict] | None = None) -> str:
    """Task message, ported from build_task + task_prompt. attack_paths=None gives T0; a list gives T1."""
    task = (f'Generate {N_EACH} positive and {N_EACH} negative instances for the requirement "{requirement.strip()}" '
            f"for the following schema.\n{schema.strip()}")
    task += ("\n\nNo maximum number of entities is specified. Prefer small entity sets, listing every entity the "
             "request needs.\n"
             "Required entity type and action inventory (? marks an optional attribute):\n"
             + json.dumps(inventory(schema_json), indent=2))
    if attack_paths is not None:
        task += ("\n\nAttack-path descriptions. The following entries from a public catalogue describe ways in which "
                 "access control can fail. Use them when choosing scenarios.\n")
        for i, a in enumerate(attack_paths, 1):
            text = re.sub(r"\s+", " ", a["text"]).strip()
            task += f"\n{i}. {a['id']} {a['name']}: {text}\n"
    task += (f"\nReturn JSON with exactly {N_EACH} positive and {N_EACH} negative scenarios, "
             "using the format in the header prompt.")
    return task
