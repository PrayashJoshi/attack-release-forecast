"""Checks that the benchmark files are intact, follow the episode rules, and reproduce the paper.

Run: uv run python forecast/bench/tests/test_reproduce.py   (or with pytest). Needs no raw data.
"""
import hashlib, json, pathlib, sys, tempfile
import numpy as np

BENCH = pathlib.Path(__file__).resolve().parents[1]
RES = BENCH.parent / "results"
sys.path.insert(0, str(BENCH))
import score as S  # noqa: E402

LEVELS = ("parent", "subtech")


def rows(path):
    return S.read_jsonl(path)


def test_manifest_checksums():
    man = json.loads((BENCH / "MANIFEST.json").read_text())
    for rel, sha in man["files"].items():
        assert hashlib.sha256((BENCH / rel).read_bytes()).hexdigest() == sha, rel


def test_episode_rules():
    for f in sorted((BENCH / "episodes").glob("*.jsonl")):
        eps = rows(f)
        assert len({e["episode_id"] for e in eps}) == len(eps), f.name
        for e in eps:
            known, cand, tg = set(e["known"]), set(e["candidates"]), set(e["targets"])
            assert tg and not known & tg and tg <= cand and not known & cand, e["episode_id"]
            if "target_created" in e:  # links back-dated before the earlier release are excluded
                assert all(c >= e["release_from_date"] for c in e["target_created"]), e["episode_id"]


def test_window_sizes():
    expect = {("parent", "primary"): (43, 30), ("parent", "post_cutoff"): (21, None),
              ("subtech", "primary"): (45, 31), ("subtech", "post_cutoff"): (25, 21)}
    for (level, w), (n, g) in expect.items():
        eps = S.load_episodes(f"groups_{level}", w)
        assert len(eps) == n and (g is None or len({e["entity"] for e in eps}) == g), (level, w)


def test_baselines_match_frozen_results_per_episode():
    for level in LEVELS:
        hr = json.loads((RES / "holdout_results.json").read_text())["modes"][level]["rows"]
        ref = {m: hr[m] for m in ("TopTech", "RecExp2y", "TIE_Top", "TIE_WMF")}
        ref["TunedBlend"] = json.loads((RES / "arms_bc.json").read_text())[level]["arm_c"]["rows"]["TunedBlend"]
        eps = {e["episode_id"]: e for e in S.load_episodes(f"groups_{level}", "all")}
        for m, per_t in ref.items():
            pred = {r["episode_id"]: r["ranking"] for r in rows(BENCH / "baselines" / f"{m}_groups_{level}.jsonl")}
            n = 0
            for per in per_t:
                for r in per:
                    e = eps[f"{r['g']}|{r['rel']}"]
                    got = S.episode_metrics([x for x in pred[e["episode_id"]] if x not in e["known"]], e["targets"])
                    assert got["r20"] == r["r20"] and abs(got["r10"] - r["r10"]) < 1e-12, (level, m, e["episode_id"])
                    n += 1
            assert n == len(pred), (level, m)


def test_headline_statistics():
    summ = json.loads((RES / "summary.json").read_text())
    res = S.evaluate("groups_parent", "primary",
                     {"RecExp2y": BENCH / "baselines/RecExp2y_groups_parent.jsonl",
                      "TunedBlend": BENCH / "baselines/TunedBlend_groups_parent.jsonl"}, ["TopTech", "RecExp2y"])
    for got, exp in ((res["comparisons"]["RecExp2y - TopTech"], summ["hypotheses"]["H1_RecExp2y_minus_TopTech_parent_t4_9"]),
                     (res["comparisons"]["TunedBlend - RecExp2y"], summ["arm_c"]["parent"]["vs_RecExp2y"]["primary_t4_9"]["TunedBlend"])):
        assert abs(got["diff"] - exp["diff"]) < 1e-12
        assert np.allclose(got["ci95"], exp["grp_ci"], atol=1e-12, rtol=0)
        assert abs(got["wilcoxon_p"] - exp["wilcoxon_grp_p"]) < 1e-12
    m = res["metrics"]
    assert round(m["TopTech"]["r20"], 3) == 0.342 and round(m["RecExp2y"]["r20"], 3) == 0.395 and round(m["TunedBlend"]["r20"], 3) == 0.408


def test_cisa_table():
    summ = json.loads((RES / "cisa_table.json").read_text())["summary"]
    for level in LEVELS:
        for w, key in (("cisa_group_original", "group_original_n7"), ("all", "all_n11")):
            res = S.evaluate(f"cisa_{level}", w, {}, ["TopTech", "RecExp2y", "TIE_Top", "TIE_WMF"])
            exp = summ[f"{level}/{key}"]
            assert res["n_episodes"] == exp["n"] and not res["comparisons"]
            for mdl in ("TopTech", "RecExp2y", "TIE_Top", "TIE_WMF"):
                assert abs(res["metrics"][mdl]["r20"] - exp[mdl]) < 1e-12, (level, w, mdl)


def test_scorer_rejects_bad_submissions():
    eps = S.load_episodes("groups_parent", "primary")
    good = {e["episode_id"]: e["known"][:2] + e["candidates"][:50] for e in eps}  # known IDs are dropped, not errors
    cases = {"missing": dict(list(good.items())[1:]),
             "unknown id": {**good, eps[0]["episode_id"]: ["T9999"]},
             "duplicate": {**good, eps[0]["episode_id"]: [eps[0]["candidates"][0]] * 2}}
    with tempfile.TemporaryDirectory() as d:
        def write(name, preds):
            p = pathlib.Path(d) / f"{name}.jsonl"
            p.write_text("".join(json.dumps({"episode_id": k, "ranking": v}) + "\n" for k, v in preds.items()))
            return p
        S.load_predictions(write("good", good), eps)
        for name, preds in cases.items():
            try:
                S.load_predictions(write(name.replace(" ", "_"), preds), eps)
            except S.SubmissionError:
                continue
            raise AssertionError(f"accepted a submission with a {name}")


def test_forward_forecast_files():
    for level in LEVELS:
        ents = None
        for f in sorted((BENCH / "forecast_v21").glob(f"*_{level}.jsonl")):
            rs = rows(f)
            assert all(r["release_from"] == "20.1" and len(r["ranking"]) == 50 == len(set(r["ranking"])) for r in rs), f.name
            e = [r["entity"] for r in rs]
            assert ents is None or e == ents, f.name
            ents = e


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    for n, f in tests:
        f()
        print(f"ok  {n}")
    print(f"{len(tests)} passed")
