"""Bounded network schema for three SL5 network clauses, in Z3-Python.

One `Instance` class serves two uses:
- `Instance.symbolic()`: every atom up to the scope bounds, with an existence flag and Z3 variables for every
  attribute. Specs evaluated on it give Z3 formulas, used for solver checks (equivalence, weaker, stronger).
- `Instance.concrete(valuation)`: a fully fixed scenario from a JSON valuation (the format test writers use).
  Specs evaluated on it simplify to True or False.

Specs are written against a small API (documented in SCHEMA_DOC, which is also what the models see):
handles for nodes, links, zones, facilities, suppliers and encryptors; `forall` / `exists` over existing atoms;
and `I.path(n, m, max_hops=None, use_link=None)` for undirected network reachability.

Interface types are generic (data, management) and were fixed before attack-path selection.
"""
from __future__ import annotations

import z3

# Scope bounds (maximum atoms per type). Equivalence checks are bounded by these.
BOUNDS = dict(facilities=3, suppliers=3, zones=4, nodes=6, encryptors=4, links=6)

NETWORKS = ["sl5", "external", "other"]
ZONE_KINDS = ["red", "black"]
INTERFACES = ["data", "management"]
MEDIA = ["copper", "fiber", "wireless"]

SCHEMA_DOC = """\
A network instance has six kinds of atoms. Every atom has a string id.
- facility: a physical site.
- supplier: a vendor of equipment.
- zone: an area inside one facility. Fields: kind ("red" or "black"), facility (a facility id).
- node: a networked device. Fields: network ("sl5" = part of the SL5 Network, "external" = part of an external
  network such as the internet or a partner network, "other" = any other network), zone (a zone id; the node's
  facility is its zone's facility), holds_protected (true if the node stores or processes SL5-protected
  information such as covered model weights or secrets).
- encryptor: an inline network encryptor. Fields: supplier (a supplier id).
- link: an undirected network connection between two different nodes. Fields: ends (two node ids),
  interface ("data" or "management"), medium ("copper", "fiber" or "wireless"), encryptors (the ids of the
  encryptors installed inline on this link, possibly none).
Maximum scope: 3 facilities, 3 suppliers, 4 zones, 6 nodes, 4 encryptors, 6 links.
Two nodes are connected by a network path if a chain of one or more links joins them (links are undirected;
any interface and any medium carry traffic)."""

API_DOC = """\
Write the specification as a Python function `spec(I)` that returns a Z3 Boolean formula. Available names:
- Z3: And, Or, Not, Implies, If, BoolVal (already imported; do not import anything).
- Quantifiers over existing atoms: forall(atoms, lambda x: ...), exists(atoms, lambda x: ...).
- Atom lists: I.facilities, I.suppliers, I.zones, I.nodes, I.encryptors, I.links.
- Identity: same(x, y) is true if x and y are the same atom.
- zone z: z.kind_is("red" | "black"), z.in_facility(f).
- node n: n.network_is("sl5" | "external" | "other"), n.in_zone(z), n.zone_kind_is("red" | "black"),
  n.in_facility(f), n.holds_protected, I.same_facility(n, m).
- encryptor e: e.supplier_is(s), I.same_supplier(e1, e2).
- link l: l.connects(n, m) (either direction), l.has_end(n), l.interface_is("data" | "management"),
  l.medium_is("copper" | "fiber" | "wireless"), l.has_encryptor(e), l.crosses_facilities (its two ends are in
  different facilities).
- Paths: I.path(n, m, max_hops=None, use_link=None) is true if n and m are different nodes joined by a chain of
  existing links. max_hops limits the chain length (None = any length within scope). use_link, if given, is a
  function from a link to a Z3 Boolean; only links where it is true may be used.
Only these names, lambda, def, return, comparisons and boolean operators are allowed."""


def _eq_idx(var, i):
    return var == i if isinstance(var, z3.ExprRef) else z3.BoolVal(var == i)


class _Atom:
    def __init__(self, I, kind, idx, exists):
        self.I, self.kind, self.idx, self.exists = I, kind, idx, exists

    def __repr__(self):
        return f"{self.kind}{self.idx}"


class Facility(_Atom):
    pass


class Supplier(_Atom):
    pass


class Zone(_Atom):
    def kind_is(self, k):
        return _eq_idx(self.I.zone_kind[self.idx], ZONE_KINDS.index(k))

    def in_facility(self, f):
        return _eq_idx(self.I.zone_fac[self.idx], f.idx)


class Node(_Atom):
    def network_is(self, k):
        return _eq_idx(self.I.node_net[self.idx], NETWORKS.index(k))

    def in_zone(self, z):
        return _eq_idx(self.I.node_zone[self.idx], z.idx)

    def zone_kind_is(self, k):
        return z3.Or([z3.And(self.in_zone(z), z.kind_is(k)) for z in self.I._zones])

    def in_facility(self, f):
        return z3.Or([z3.And(self.in_zone(z), z.in_facility(f)) for z in self.I._zones])

    @property
    def holds_protected(self):
        return self.I.node_prot[self.idx]


class Encryptor(_Atom):
    def supplier_is(self, s):
        return _eq_idx(self.I.enc_sup[self.idx], s.idx)


class Link(_Atom):
    def connects(self, n, m):
        a, b = self.I.link_a[self.idx], self.I.link_b[self.idx]
        return z3.Or(z3.And(_eq_idx(a, n.idx), _eq_idx(b, m.idx)), z3.And(_eq_idx(a, m.idx), _eq_idx(b, n.idx)))

    def has_end(self, n):
        return z3.Or(_eq_idx(self.I.link_a[self.idx], n.idx), _eq_idx(self.I.link_b[self.idx], n.idx))

    def interface_is(self, k):
        return _eq_idx(self.I.link_if[self.idx], INTERFACES.index(k))

    def medium_is(self, k):
        return _eq_idx(self.I.link_med[self.idx], MEDIA.index(k))

    def has_encryptor(self, e):
        return self.I.link_enc[self.idx][e.idx]

    @property
    def crosses_facilities(self):
        I = self.I
        return z3.Or([z3.And(self.connects(n, m), z3.Not(I.same_facility(n, m)))
                      for n in I._nodes for m in I._nodes if n.idx < m.idx])


def forall(atoms, body):
    return z3.And([z3.Implies(a.exists, body(a)) for a in atoms] or [z3.BoolVal(True)])


def exists(atoms, body):
    return z3.Or([z3.And(a.exists, body(a)) for a in atoms] or [z3.BoolVal(False)])


def same(x, y):
    return z3.BoolVal(x.kind == y.kind and x.idx == y.idx)


class Instance:
    """A network instance. In the symbolic form `wf` holds the schema facts; in the concrete form it is True."""

    def __init__(self, counts, symbolic):
        self.counts, self.symbolic = counts, symbolic
        self.wf = []
        self._path_cache = {}

    # Public atom lists (specs quantify over these with forall / exists).
    @property
    def facilities(self):
        return self._facs

    @property
    def suppliers(self):
        return self._sups

    @property
    def zones(self):
        return self._zones

    @property
    def nodes(self):
        return self._nodes

    @property
    def encryptors(self):
        return self._encs

    @property
    def links(self):
        return self._links

    def same_facility(self, n, m):
        return z3.Or([z3.And(n.in_facility(f), m.in_facility(f)) for f in self._facs])

    def same_supplier(self, e1, e2):
        return z3.Or([z3.And(e1.supplier_is(s), e2.supplier_is(s)) for s in self._sups])

    def path(self, n, m, max_hops=None, use_link=None):
        """Undirected reachability by fixed-point iteration, bounded by max_hops (default: nodes - 1)."""
        N = len(self._nodes)
        hops = N - 1 if max_hops is None else max(0, min(int(max_hops), N - 1))
        if hops == 0 or n.idx == m.idx:
            return z3.BoolVal(False)
        usable = [l.exists if use_link is None else z3.simplify(z3.And(l.exists, use_link(l))) for l in self._links]
        key = (hops, tuple(u.sexpr() for u in usable))  # cache by the link filter's meaning, not its identity
        if key not in self._path_cache:
            adj = [[z3.BoolVal(False) if i == j else
                    z3.simplify(z3.Or([z3.And(usable[k], l.connects(self._nodes[i], self._nodes[j]))
                                       for k, l in enumerate(self._links)] or [z3.BoolVal(False)]))
                    for j in range(N)] for i in range(N)]
            reach = [row[:] for row in adj]
            for _ in range(hops - 1):
                reach = [[z3.simplify(z3.Or(reach[i][j], *[z3.And(reach[i][k], adj[k][j]) for k in range(N)]))
                          for j in range(N)] for i in range(N)]
            self._path_cache[key] = reach
        return self._path_cache[key][n.idx][m.idx]

    # ---- constructors ----
    @classmethod
    def symbolic(cls, bounds=BOUNDS):
        I = cls(dict(bounds), True)
        B = bounds
        ex = lambda p, k: [z3.Bool(f"{p}{i}_ex") for i in range(B[k])]
        fx, sx, zx, nx, ex_, lx = (ex("fac", "facilities"), ex("sup", "suppliers"), ex("zone", "zones"),
                                   ex("node", "nodes"), ex("enc", "encryptors"), ex("link", "links"))
        I._facs = [Facility(I, "facility", i, fx[i]) for i in range(B["facilities"])]
        I._sups = [Supplier(I, "supplier", i, sx[i]) for i in range(B["suppliers"])]
        I._zones = [Zone(I, "zone", i, zx[i]) for i in range(B["zones"])]
        I._nodes = [Node(I, "node", i, nx[i]) for i in range(B["nodes"])]
        I._encs = [Encryptor(I, "encryptor", i, ex_[i]) for i in range(B["encryptors"])]
        I._links = [Link(I, "link", i, lx[i]) for i in range(B["links"])]
        iv = lambda name, n: [z3.Int(f"{name}{i}") for i in range(n)]
        I.zone_kind, I.zone_fac = iv("zone_kind", B["zones"]), iv("zone_fac", B["zones"])
        I.node_net, I.node_zone = iv("node_net", B["nodes"]), iv("node_zone", B["nodes"])
        I.node_prot = [z3.Bool(f"node_prot{i}") for i in range(B["nodes"])]
        I.enc_sup = iv("enc_sup", B["encryptors"])
        I.link_a, I.link_b = iv("link_a", B["links"]), iv("link_b", B["links"])
        I.link_if, I.link_med = iv("link_if", B["links"]), iv("link_med", B["links"])
        I.link_enc = [[z3.Bool(f"link{l}_enc{e}") for e in range(B["encryptors"])] for l in range(B["links"])]
        wf = I.wf

        def ref_ok(var, targets):  # var points at an existing atom of the target list
            return z3.Or([z3.And(var == t.idx, t.exists) for t in targets])

        for z in I._zones:
            wf += [z3.And(I.zone_kind[z.idx] >= 0, I.zone_kind[z.idx] < len(ZONE_KINDS)),
                   z3.Implies(z.exists, ref_ok(I.zone_fac[z.idx], I._facs))]
        for n in I._nodes:
            wf += [z3.And(I.node_net[n.idx] >= 0, I.node_net[n.idx] < len(NETWORKS)),
                   z3.Implies(n.exists, ref_ok(I.node_zone[n.idx], I._zones))]
        for e in I._encs:
            wf += [z3.Implies(e.exists, ref_ok(I.enc_sup[e.idx], I._sups))]
        for l in I._links:
            wf += [z3.And(I.link_if[l.idx] >= 0, I.link_if[l.idx] < len(INTERFACES)),
                   z3.And(I.link_med[l.idx] >= 0, I.link_med[l.idx] < len(MEDIA)),
                   z3.Implies(l.exists, z3.And(ref_ok(I.link_a[l.idx], I._nodes), ref_ok(I.link_b[l.idx], I._nodes),
                                               I.link_a[l.idx] != I.link_b[l.idx]))]
            for e in I._encs:
                wf.append(z3.Implies(I.link_enc[l.idx][e.idx], z3.And(l.exists, e.exists)))
        # Existing atoms are a prefix of each list (removes symmetric duplicates; does not restrict instances).
        for atoms in (I._facs, I._sups, I._zones, I._nodes, I._encs, I._links):
            for a, b in zip(atoms, atoms[1:]):
                wf.append(z3.Implies(b.exists, a.exists))
        return I

    @classmethod
    def concrete(cls, val):
        """From a JSON valuation. Raises ValueError with a reason if the valuation is not a valid instance."""
        problems = check_valuation(val)
        if problems:
            raise ValueError("; ".join(problems[:5]))
        T = z3.BoolVal(True)
        fac_ids = list(val["facilities"])
        sup_ids = list(val["suppliers"])
        zones, nodes, encs, links = val["zones"], val["nodes"], val["encryptors"], val["links"]
        zi = {z["id"]: i for i, z in enumerate(zones)}
        ni = {n["id"]: i for i, n in enumerate(nodes)}
        ei = {e["id"]: i for i, e in enumerate(encs)}
        I = cls(dict(facilities=len(fac_ids), suppliers=len(sup_ids), zones=len(zones), nodes=len(nodes),
                     encryptors=len(encs), links=len(links)), False)
        I._facs = [Facility(I, "facility", i, T) for i in range(len(fac_ids))]
        I._sups = [Supplier(I, "supplier", i, T) for i in range(len(sup_ids))]
        I._zones = [Zone(I, "zone", i, T) for i in range(len(zones))]
        I._nodes = [Node(I, "node", i, T) for i in range(len(nodes))]
        I._encs = [Encryptor(I, "encryptor", i, T) for i in range(len(encs))]
        I._links = [Link(I, "link", i, T) for i in range(len(links))]
        I.zone_kind = [ZONE_KINDS.index(z["kind"]) for z in zones]
        I.zone_fac = [fac_ids.index(z["facility"]) for z in zones]
        I.node_net = [NETWORKS.index(n["network"]) for n in nodes]
        I.node_zone = [zi[n["zone"]] for n in nodes]
        I.node_prot = [z3.BoolVal(bool(n["holds_protected"])) for n in nodes]
        I.enc_sup = [sup_ids.index(e["supplier"]) for e in encs]
        I.link_a = [ni[l["ends"][0]] for l in links]
        I.link_b = [ni[l["ends"][1]] for l in links]
        I.link_if = [INTERFACES.index(l["interface"]) for l in links]
        I.link_med = [MEDIA.index(l["medium"]) for l in links]
        I.link_enc = [[z3.BoolVal(e["id"] in l["encryptors"]) for e in encs] for l in links]
        return I


def check_valuation(val) -> list[str]:
    """Schema and scope check for a JSON valuation. Returns a list of problems (empty if valid)."""
    p = []
    if not isinstance(val, dict):
        return ["valuation is not an object"]
    keys = ["facilities", "suppliers", "zones", "nodes", "encryptors", "links"]
    for k in keys:
        if not isinstance(val.get(k), list):
            p.append(f"missing or non-list {k}")
    if p:
        return p
    for k in keys:
        if len(val[k]) > BOUNDS[k]:
            p.append(f"{k}: {len(val[k])} exceeds scope {BOUNDS[k]}")

    def ids_of(lst, simple):
        out = []
        for x in lst:
            i = x if simple else (x.get("id") if isinstance(x, dict) else None)
            if not isinstance(i, str):
                p.append(f"bad id {x!r:.60}")
            out.append(i)
        return out

    facs, sups = ids_of(val["facilities"], True), ids_of(val["suppliers"], True)
    zones, nodes = ids_of(val["zones"], False), ids_of(val["nodes"], False)
    encs, links = ids_of(val["encryptors"], False), ids_of(val["links"], False)
    allids = [i for i in facs + sups + zones + nodes + encs + links if i is not None]
    if len(allids) != len(set(allids)):
        p.append("duplicate ids")
    for z in val["zones"]:
        if not isinstance(z, dict):
            continue
        if z.get("kind") not in ZONE_KINDS:
            p.append(f"zone {z.get('id')}: bad kind {z.get('kind')!r}")
        if z.get("facility") not in facs:
            p.append(f"zone {z.get('id')}: unknown facility {z.get('facility')!r}")
    for n in val["nodes"]:
        if not isinstance(n, dict):
            continue
        if n.get("network") not in NETWORKS:
            p.append(f"node {n.get('id')}: bad network {n.get('network')!r}")
        if n.get("zone") not in zones:
            p.append(f"node {n.get('id')}: unknown zone {n.get('zone')!r}")
        if not isinstance(n.get("holds_protected"), bool):
            p.append(f"node {n.get('id')}: holds_protected not boolean")
    for e in val["encryptors"]:
        if isinstance(e, dict) and e.get("supplier") not in sups:
            p.append(f"encryptor {e.get('id')}: unknown supplier {e.get('supplier')!r}")
    for l in val["links"]:
        if not isinstance(l, dict):
            continue
        ends = l.get("ends")
        if not (isinstance(ends, list) and len(ends) == 2 and all(x in nodes for x in ends) and ends[0] != ends[1]):
            p.append(f"link {l.get('id')}: ends must be two different node ids")
        if l.get("interface") not in INTERFACES:
            p.append(f"link {l.get('id')}: bad interface {l.get('interface')!r}")
        if l.get("medium") not in MEDIA:
            p.append(f"link {l.get('id')}: bad medium {l.get('medium')!r}")
        le = l.get("encryptors")
        if not (isinstance(le, list) and all(x in encs for x in le) and len(le) == len(set(le))):
            p.append(f"link {l.get('id')}: encryptors must be a list of distinct encryptor ids")
    for item in val["zones"] + val["nodes"] + val["encryptors"] + val["links"]:
        if not isinstance(item, dict):
            p.append("non-object atom")
    return p


def evaluate(spec_fn, I) -> bool:
    """Truth value of a spec on a concrete instance."""
    r = z3.simplify(z3.BoolVal(True) if spec_fn is None else spec_fn(I))
    if z3.is_true(r):
        return True
    if z3.is_false(r):
        return False
    s = z3.Solver()
    s.add(r)
    return s.check() == z3.sat
