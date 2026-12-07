# Post-hoc descriptive checks

Computed after the analysis plan was frozen. No test is added and no correction applies. Brackets are 95% intervals that resample groups (B = 2000, seed 7). Differences are Recall@20 unless named.

## 1. H1: RecExp2y - TopTechniques, parent, t = 4..9

43 episodes, 30 groups, 382 new links (median 5 per episode, range 1 to 35).

| Model | R@10 | R@20 | R@50 | NDCG@20 |
|---|---|---|---|---|
| TopTech | 0.213 | 0.342 | 0.669 | 0.256 |
| RecExp2y | 0.283 | 0.395 | 0.625 | 0.297 |
| TunedBlend | 0.272 | 0.408 | 0.638 | 0.307 |

| Check | Result |
|---|---|
| Episodes | 12 better, 25 tied, 6 worse |
| Share of the summed gain from the 3 best episodes | 88.7% |
| Without those 3 | +0.006 [-0.015, +0.029] |
| Without the 3 best and 3 worst | +0.019 [+0.005, +0.036] |
| Episodes with 5+ new links (23), R@20 | +0.011 [-0.026, +0.048] |
| Same episodes, R@10 | +0.044 [+0.016, +0.076] |
| All episodes, r10 | +0.070 [+0.026, +0.124] |
| All episodes, r20 | +0.052 [+0.010, +0.107] |
| All episodes, r50 | -0.045 [-0.121, +0.011] |
| All episodes, ndcg20 | +0.041 [+0.024, +0.061] |
| New links in the top 20 | 124 vs 116 of 382 |
| Link-weighted recall | 0.325 vs 0.304 |
| Hits gained and lost against TopTechniques | 26 gained, 18 lost |
| Gained hits on T1584, T1585, T1587, T1608 | 13 of 26 |
| Ties broken at random | +0.052 [+0.010, +0.108] |

Three best episodes: G0007|14.1->15.1 (1 new, +1.00); G0094|15.1->16.1 (2 new, +0.50); G0065|16.1->17.1 (4 new, +0.50).

## 2. TunedBlend - RecExp2y

8 better, 34 tied, 1 worse. Episodes with 5+ new links: +0.026 [+0.010, +0.044]. R@10: -0.011 [-0.035, +0.006].

## 3. Random split, v20.0, parent: RecExp2y - TopTechniques

-0.042 [-0.090, +0.002] over 30 groups (mean of 5 seeds per group). The upper bound is close to zero.

## 4. Concentration, sub-technique, post-cutoff

- corpus_term: -0.093 [-0.196, -0.025]; 2 better, 11 tied, 10 worse (better = positive). Largest episode G1006 17.1->18.1 carries 47%; without it -0.052 [-0.094, -0.012]; without the 3 largest -0.032 [-0.073, +0.006].
- tie_wmf_minus_tie_top: +0.092 [+0.019, +0.204]; 12 better, 8 tied, 3 worse (better = positive). Largest episode G1006 17.1->18.1 carries 47%; without it +0.051 [+0.007, +0.103]; without the 3 largest +0.027 [-0.010, +0.064].

## 5. Recency order, CISA comparison, forward forecast

- 0 of 187 same-release episode pairs order their shared techniques differently under RecExp2y (top-50 lists); their top 20 share 7.7 on average.
- CISA, sub-technique, 7 group advisories: TIE_Top - TopTechniques +0.055; Dragonfly supplies 61% of it.
- Forward forecast: 174 groups. SHA-256 of bench/MANIFEST.json: `bb2fcac422ef3e6a7a2621f54ecb8a2a7793b7ca64eda631b263b5d5cdddc43f`.
