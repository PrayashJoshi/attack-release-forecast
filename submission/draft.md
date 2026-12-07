# Recency Sets the Bar: Forecasting Threat Group Techniques on Time-Ordered ATT&CK Releases

Prayash Joshi, 
Independent, 
with Apart Research

<!-- The author's own Markdown draft. Agents do not edit, rewrite or expand this file unless the author asks.
Sections follow the official sprint template. Port finished sections into main.tex without changing wording.
Hard cap: 8 template pages excluding references and appendices (about 4-6 pages in the two-column main.tex). -->

## Abstract

<!-- 150-250 words, written last: problem, approach, key results, main takeaway. -->

Threat intelligence teams use MITRE ATT&CK group profiles to plan detection. Those profiles only capture what MITRE has published and grow release by release. Technique forecasters, notably MITRE's Technique Inference Engine (TIE), rank missing techniques from observed ones, yet TIE is evaluated on links held out from the same snapshot. We are interested in how well forecasters rank the new links added in a later release. We test across eleven Enterprise ATT&CK releases, hide the next release, and score each forecaster on what MITRE adds to a group after excluding techniques each group already has. For parent techniques, weighting recent links across groups (recency) places 40% of a group's next additions in the top 20 on average across episodes, compared with 34% for unweighted popularity. Both forecasters tie in most episodes, and three episodes with few new links account for nearly all of recency's gain. The model family behind TIE shows no evidence of beating popularity, while a tuned blend of recency and technique similarity yields a small gain over recency. For sub-techniques, TIE's report counts trail ATT&CK popularity mainly because of which reports TIE counts and how, rather than missing techniques or snapshot age. An ATT&CK forecaster should beat recency on a later release before earning an analyst's time. We share the benchmark and forecasts committed before the next release exists.


## 1. Introduction

<!-- Problem and why it matters in practice; background; threat model or failure mode; prior work that motivates it. -->

MITRE ATT&CK is a public catalogue of attack techniques and the groups reported to use them. An analyst reviewing a group sees only what MITRE has linked so far. In version 17.1 (May 2025), MITRE linked Scattered Spider to 32 techniques. Six months later, by version 18.1, MITRE added 18 more. One of those additions was fake social media profiles (T1585.001). CISA reported that technique in November 2023 [CISA AA23-320A], but MITRE did not link it to Scattered Spider until version 18.1. A new link records when MITRE published a technique for a group, not when the group adopted it. Given only version 17.1, could a forecaster have ranked those upcoming links near the top (Figure 1)?

Knowing what a group profile is still missing matters because security teams use ATT&CK group pages to spot defensive gaps and guide investment [ATT&CK Design]. MITRE notes that those pages hold only a subset of open reporting [ATT&CK Groups]. Tools such as MITRE's Technique Inference Engine (TIE) rank further techniques from the ones already observed \cite{turner2025tie}, but TIE's evaluation compares against popularity on links sampled at random from a single snapshot \cite{ctid_tie_code}. That setup cannot tell an analyst which links MITRE will publish next. In recommender research, recency-aware popularity is a strong baseline \cite{ji2020popularity}, and offline evaluation is expected to follow global time \cite{sun2023fresh}. We test forecasters across eleven Enterprise ATT&CK releases by observing one release, ranking the techniques each group lacks, and scoring against the next (Section 3). Under this release-order test, a count that weights recent links more heavily is the baseline a new forecaster has to beat.

Our main contributions in this sprint are as follows:

1. Recency sets the bar in release order (Sections 4.1–4.2). Measuring Recall@20, the share of a group's new links found in the top 20, recency averages 0.395 against 0.342 for popularity at the parent-technique level. The gain comes mostly from better ordering near the top of the list and is concentrated in three groups with few new links. Factorization shows no evidence of beating popularity, and a tuned blend yields a small gain over recency.
2. Corpus explains why TIE's report counts trail ATT&CK popularity (Section 4.3, Figure 2). At the sub-technique level after TIE's September 2024 snapshot, TIE's report counts fall behind ATT&CK popularity mainly because of which reports TIE counts and because it counts reports rather than groups, not because of missing techniques or snapshot age. One group supplies much of this gap.
3. A release-order benchmark for future forecasters (Section 3). We share the test cases, scorer, reference rankings, and forecasts from release 20.1 committed before version 21 exists, so any ranking for a group such as Scattered Spider can be scored the same way.

## 2. Related Work

<!-- Most similar work and how this differs; when someone would use this; what insight is new. -->

Turner et al. \cite{turner2025tie} train TIE on 6,236 reports using weighted matrix factorization and BPR to rank further techniques for a campaign from observed ones. On a 20% holdout sampled at random in the released code \cite{ctid_tie_code}, they report factorization about 18% above a frequency baseline on Recall@20 \cite{turner2025tie}. Separately, Saha et al. \cite{saha2025kitten} show that only 34% of ATT&CK groups have a technique no other group uses, which helps explain why a plain count is hard to beat. TIE asks what else occurred in a campaign; we ask what the next ATT&CK release will add.

The closest work we found orders ATT&CK data by date: one study of malware and two unreviewed projects on group techniques. Kaiser et al. \cite{kaiser2021afp} sort ATT&CK malware by discovery date, train on the older 80%, and forecast the technique sets of the newest 20%. TemporalCTI \cite{temporalcti}, an unreviewed project, runs a rolling year-by-year test of group techniques from 2022 to 2025 and already observes a recency baseline beating a frequency baseline. A course project, attack-link-prediction \cite{konan2026linkpred}, splits release 20.1 by the year each link was created, finding that popularity is a strong baseline and that filling gaps is easier than forecasting later links. Unlike those studies, we evaluate successive ATT&CK releases with group-level uncertainty intervals and isolate why TIE's report counts trail ATT&CK popularity.

Offline evaluation studies in recommender systems and temporal graphs reinforce this picture. Ji et al. \cite{ji2020popularity} show on MovieLens that time-decayed popularity beats all-time popularity, and later work demonstrates that ignoring the global timeline leaks future data \cite{ji2023leakage,sun2023fresh}. Several neural recommenders have also lost to simple heuristics \cite{ferraridacrema2019progress}, while recurrence baselines proved strong on temporal graphs, partly due to easy negative samples \cite{poursafaei2022dgb,gastinger2024history}. Because those graph baselines predict recurring links whereas our task excludes known links, we adopt the evaluation lesson rather than the method: any new forecaster of ATT&CK links should be compared against recency and the blend.

## 3. Methods

<!-- Replicable: data, models, parameters, design choices with prior work behind them, what did not work. -->

### 3.1 Task, releases, and episodes

We build our release-order evaluation from eleven Enterprise ATT&CK releases in MITRE's STIX repository \cite{attack_stix_data}, spanning v10.1 (10 November 2021) to v20.0 (13 October 2026). We drop revoked and deprecated objects before extracting links. Consecutive releases form ten transitions ($t = 0$ to $9$). We use transitions $t = 0$ to $3$ (v10.1 to v14.1) as a warm-up window for tuning only. Transitions $t = 4$ to $9$ (v14.1 to v20.0) form the primary window. Within the primary window, transitions $t = 6$ to $9$ (v16.1 to v20.0) form the post-snapshot window starting with the first release after the September 2024 TIE snapshot. This post-snapshot window is a subset of the primary window rather than an independent replication.

On each transition, a forecaster observes the earlier release and ranks only the techniques each group lacks. We score that ranking against the *new links* MITRE adds to that group in the next release. A group-technique link counts as a new link if it is absent in the earlier release and present in the next release, provided two rules hold. First, the technique must already exist in the earlier release. Second, the link's STIX `created` date must be on or after the earlier release date. An *episode* is one group in one transition where the group has at least one technique in the earlier release and gains at least one new link in the next release. We evaluate both sub-techniques as published and parent techniques. At the parent-technique level, we map each sub-technique to its parent and give each group-parent link the earliest STIX `created` date among that group's links to the parent's sub-techniques. Under these rules, the primary window yields 43 parent-technique episodes across 30 groups (382 new links) and 45 sub-technique episodes across 31 groups (577 new links). Across those 43 parent-technique episodes, the median number of new links is 5 (range 1 to 35).

The date rule on STIX `created` timestamps changes which forecaster leads at the sub-technique level in the primary window (a descriptive comparison with no interval). With the date rule (45 episodes), recency scores 0.185 against 0.173 for factorization. Without the date rule (66 episodes), recency drops to 0.125 and trails factorization at 0.132.

In a descriptive check added after our analysis plan, we measure how far MITRE's new links lag their cited sources. Across the 365 of 382 primary parent-technique new links that cite a dated source (17 lack one), the newest cited source predates the release by a median of 0.8 years. In 57% of those 365 links, that lag is under one year.

### 3.2 Forecasters and chronological tuning

Table 1 summarizes the six forecasters we evaluate. Let $M_{gj} = 1$ if group $g$ has a link to technique $j$ in the observed release and $0$ otherwise. Let $a_{gj}$ be that link's age in years from its STIX `created` date to the observed release date. Then

$$\mathrm{popularity}(j) = \sum_{g} M_{gj}, \qquad \mathrm{recency}(j) = \sum_{g} M_{gj}\, e^{-a_{gj}/\tau}, \quad \tau = 2\text{ years}. \tag{1}$$

Popularity counts how many groups have a link to a technique in the observed release, mirroring the frequency baseline in TIE's evaluation \cite{turner2025tie}. Recency down-weights older links with decay constant $\tau = 2$ years (a half-life of 1.4 years), adapting time-decayed popularity from recommender systems \cite{ji2020popularity}. Both forecasters give every group the same candidate order after excluding techniques the group already has.

Our *factorization* forecaster applies weighted alternating least squares (ALS) \cite{hu2008implicit}, the model family behind TIE \cite{turner2025tie}. From the observed release, we build a binary matrix whose rows are all groups, software, and campaigns and whose columns are techniques. We score candidate technique $j$ for a group by taking the inner product of the group's factor vector and the technique's factor vector. We search a 64-setting grid over factor count ($k \in \{4, 8, 16, 32\}$), confidence weight ($\alpha \in \{0.5, 1, 5, 10\}$), and regularization ($\text{reg} \in \{0.01, 0.1, 1, 10\}$). Each fit runs 10 iterations with a fixed random seed. We also run four descriptive factorization variants tuned on earlier transitions. These four variants are weighted ALS on groups only (64 settings), weighted ALS with age-weighted confidence $e^{-a/2.5}$ on the full matrix (64 settings), and Bayesian personalized ranking \cite{rendle2009bpr} (9 settings) on groups only or on the full matrix.

Our *blend* forecaster combines recency with technique similarity (labelled *recency + similarity* in Figure 1). We define the similarity between two techniques as the cosine between their columns in the binary group-software-campaign matrix. For group $g$, we compute the similarity score of candidate technique $j$ by summing its cosine similarities to group $g$'s known techniques $i$. We weight each known link by $e^{-a_{gi}/2.5}$ using a 2.5-year decay constant fixed during exploratory work. The blend scores each candidate as $(1 - \lambda)\,\sigma(\mathrm{recency}) + \lambda\,\sigma(\mathrm{similarity})$, where $\sigma$ scales scores across the group's candidates. We select the scaling $\sigma$ (rank percentile, min-max, or z-score) and mixing weight $\lambda \in \{0, 0.1, \dots, 1\}$ jointly on earlier transitions. A planned group-size variant replaces $\lambda$ with $n_g / (n_g + m)$, where $n_g$ is the group's number of known techniques. For that variant, we select $\sigma$ and $m$ (11 grid values from 0 to 1,000) jointly on earlier transitions.

We build two cross-corpus forecasters from the 7 September 2024 snapshot of TIE's published 6,236-report dataset \cite{ctid_tie_code}. *TIE's report counts* ranks each technique by how many of those 6,236 reports mention that technique. *TIE factorization* is our own weighted ALS fit to the binary report-by-technique matrix (10 iterations with a fixed seed) rather than MITRE's shipped model weights. We fit TIE factorization with one setting per level chosen during exploratory work ($k = 4, \alpha = 1, \text{reg} = 0.01$ for parent techniques; $k = 16, \alpha = 5, \text{reg} = 1$ for sub-techniques). We define TIE's vocabulary as the set of techniques that appear in TIE's reports. To score a group, we fold its known techniques inside TIE's vocabulary into the fitted technique factors with one least-squares step. Both TIE forecasters rank techniques outside TIE's vocabulary below every technique inside that vocabulary. We evaluate both TIE forecasters only in the post-snapshot window ($t = 6$ to $9$).

For every tuned forecaster, we choose the settings for transition $t$ by mean Recall@20 over transitions $0$ to $t - 1$ alone. Restricting tuning to transitions $0$ to $t - 1$ prevents later releases from leaking into the rankings at transition $t$ \cite{ji2023leakage,sun2023fresh}. We break ties in any forecaster's ranking by ascending technique ID.

**Table 1.** Forecasters evaluated in the release-order holdout. The first four use ATT&CK releases up to transition $t$ (with earlier transitions used only for tuning); the TIE pair uses TIE's September 2024 report snapshot, and TIE factorization also folds in the target group's known links from the observed release.

| Forecaster | Score of candidate technique $j$ | Data used | Tuned on earlier transitions |
|---|---|---|---|
| Popularity | $\sum_g M_{gj}$ (Eq. 1) | Groups | None |
| Recency | $\sum_g M_{gj} e^{-a_{gj}/\tau}$, $\tau = 2$ years (Eq. 1) | Groups, link dates | None |
| Factorization | Weighted ALS factor inner product | Groups, software, campaigns | $k, \alpha, \text{reg}$ (64 settings) |
| Blend (recency + similarity) | $(1 - \lambda)\,\sigma(\mathrm{recency}) + \lambda\,\sigma(\mathrm{similarity})$ | Groups, software, campaigns, link dates | $\sigma$ (3 scalings), $\lambda$ (11 values) |
| TIE's report counts | Number of TIE reports mentioning $j$ | TIE's 6,236 reports | None |
| TIE factorization | Weighted ALS on reports, target group folded in | TIE's reports, target group's known links | None (fixed per level) |

### 3.3 Scoring, gap decomposition, and planned tests

Our primary metric is Recall@20 per episode, averaged equally across episodes (macro-average). We choose a cutoff of 20 as a shortlist a threat-hunting team could work through. We report Recall@10, Recall@50, and NDCG@20 as planned secondary metrics. Because the 43 primary parent-technique episodes come from 30 groups, repeated episodes from the same group are not independent. We therefore compute 95% group-clustered bootstrap intervals by resampling groups rather than episodes (2,000 draws with a fixed seed). For hypothesis tests, we apply two-sided Wilcoxon signed-rank tests to per-group mean differences.

On the post-snapshot window ($t = 6$ to $9$), we split the total Recall@20 gap between TIE's report counts and ATT&CK popularity into three additive steps. On each post-snapshot transition, we define the shared vocabulary as the techniques present in both the observed ATT&CK release and TIE's vocabulary. We drop episodes with no new link inside that shared vocabulary and compute all steps on the remaining episodes. First, we define the *vocabulary* step as the total gap across all candidates and new links minus the gap measured after restricting both to the shared vocabulary. Second, we define the *age* step within the shared vocabulary as ATT&CK popularity frozen at v15.1 (the last release before TIE's September 2024 snapshot) minus current ATT&CK popularity. Third, we define the *corpus* step within the shared vocabulary as TIE's report counts minus that frozen v15.1 popularity. These three steps sum to the total gap between TIE's report counts and ATT&CK popularity. We fixed this step order in our analysis plan, and a different order could divide the gap differently. The corpus step bundles two differences that this decomposition cannot separate. One is which reports TIE includes, and the other is counting reports rather than ATT&CK groups. Inside the shared vocabulary, we also compute TIE factorization minus TIE's report counts as a separate comparison.

We test three primary hypotheses together under Holm correction \cite{holm1979simple}:

- **H1** (parent-technique level, $t = 4$ to $9$): recency minus popularity is above zero.
- **H2** (parent-technique level, $t = 4$ to $9$): factorization minus popularity differs from zero.
- **H3** (sub-technique level, $t = 6$ to $9$): the corpus step of TIE's report counts minus popularity is below zero.

If factorization does not score significantly above popularity after Holm correction, we report no evidence that factorization beats popularity rather than claiming equality. In every case, we report the 95% upper bound of factorization minus popularity.

We also run two planned secondary comparisons outside the Holm family. First, we compute blend minus recency at the parent-technique level in the primary window and judge that difference against a 0.02 Recall@20 margin set after exploratory runs. Under our planned decision rule, we conclude that the blend adds less than the margin if the 95% upper bound of blend minus recency falls below 0.02. Otherwise, we conclude that the blend adds a gain if the 95% lower bound of blend minus recency lies above zero. If neither condition holds, we call the result inconclusive. Second, we compare the per-group difference (factorization minus popularity) under a random split against the same per-group difference in release order. On release v20.0 at the parent-technique level, we hold out 20% of each group's links at random across five seeds and compute the random-split difference minus the release-order difference across the 30 primary groups (protocol in Appendix B). We conclude that a random split flatters factorization only if the 95% group-clustered lower bound of that random-minus-release contrast lies above zero.

### 3.4 Seen data, benchmark package, and scope exclusions

Before we wrote our analysis plan, we ran exploratory experiments that scored every transition from v10.1 to v20.0 at both the parent-technique and sub-technique levels. Our analysis plan therefore fixes the scoring rules and statistical tests, but it does not make releases v10.1 to v20.0 unseen data. We had already scored popularity, recency, and factorization on those transitions during exploratory work. We computed the three-step TIE gap decomposition, the blend with jointly tuned scaling, and the random-split comparison only after fixing the analysis plan. We recorded later descriptive checks as dated amendments to the plan, and Section 4 labels every check added after the plan.

To let other researchers score new forecasters under this exact protocol, we share a standalone benchmark with the submission. The benchmark includes all 78 parent-technique episodes and 83 sub-technique episodes across $t = 0$ to $9$, along with eleven illustrative CISA advisory cases. A standalone scorer in the benchmark enforces our episode rules and computes our group-clustered statistics. The benchmark also provides top-50 reference rankings for five forecasters (popularity, recency, blend, TIE's report counts, and TIE factorization). Because ATT&CK v20.1 (5 November 2026) adds zero group-technique links over v20.0, the transition from v20.1 to v21 is our first unseen test. Before v21 exists, we saved v20.1 rankings for all 174 groups in ATT&CK Enterprise across those same five forecasters. For those v20.1 rankings, we chose the blend's scaling and mixing weight over transitions $t = 0$ to $9$ (z-score with $\lambda = 0.4$ for parent techniques; min-max with $\lambda = 0.6$ for sub-techniques). We commit to those v20.1 rankings using the SHA-256 checksum of our benchmark manifest reported in Code and Data.

We considered two additional replications and decided not to run them. On ATT&CK Enterprise software entities across the warm-up transitions ($t = 0$ to $3$), recency and popularity give the same Recall@20 for 85% of software entities at the parent-technique level and 98% at the sub-technique level. Because those two forecasters rarely differ on software entities, we computed no software outcomes outside the warm-up window. On ATT&CK Mobile and ATT&CK ICS across v10.1 to v20.0, our episode rules yield only 2 Mobile group episodes and 0 ICS group episodes in the primary window. Because too few episodes remain to evaluate forecasters, we ran no forecasters on Mobile or ICS.

## 4. Results

<!-- Findings with evidence and at least one figure; observation vs interpretation; significance and robustness. -->

### 4.1 Recency beats popularity, mostly near the top of the list

At the parent-technique level in the primary window, recency averages 0.395 Recall@20 against 0.342 for popularity (Table 2). The difference is +0.052 [+0.010, +0.107] with Holm $p = 0.037$, supporting H1. In checks added after our analysis plan, recency beats popularity in 12 episodes and trails in 6 while both forecasters tie in 25 episodes. Three small episodes (with 1, 2, and 4 new links) supply 89% of the summed Recall@20 gain. In those post-plan checks, the 95% interval crosses zero both without those three episodes (+0.006) and on the 23 episodes with five or more new links (+0.011; Table 3). Removing both the three highest-gain and three lowest-gain episodes leaves a smaller positive difference (+0.019) whose 95% interval stays above zero (Table 3).

Recency's edge comes mainly from ordering the top of the ranking rather than placing many more new links in the top 20. Across all 382 primary parent-technique new links, recency places 124 in the top 20 and popularity places 116 (a post-plan count of 26 hits gained and 18 lost). Planned secondary metrics show the same concentration near the top of the ranking (Tables 2 and 3). At Recall@10, recency leads popularity by +0.070 (0.283 against 0.213) with a 95% interval above zero. At NDCG@20, recency scores 0.297 against 0.256 for popularity. At Recall@50, the difference reverses sign to -0.045 (0.625 against 0.669 for popularity) with a 95% interval that crosses zero. In a post-plan hit breakdown, half of the 26 hits recency gains over popularity (13 of 26) fall on four Resource Development techniques (T1584, T1585, T1587, and T1608). We interpret this pattern as recency tracking which techniques MITRE has recently added across many groups rather than identifying what is specific to a single group.

At the parent-technique level, post-plan transition checks show recency scoring above popularity in five of the six primary transitions (all except v17.1 to v18.1; Appendix B). In post-plan leave-one-out checks, dropping v15.1 to v16.1 (14 of the 43 episodes) gives a difference of +0.056 and moves the 95% interval across zero (Table 3). Dropping any of the other five transitions leaves the 95% interval above zero (Appendix B). In a post-plan check, breaking ties at random gives a difference of +0.052 with a 95% interval above zero (Table 3). In a post-plan curation check, we remove batch-added links (defined as any technique added to 3 or more groups in one release; 27 of 382 links). Across the remaining 40 episodes, recency still leads popularity by +0.058 with a 95% interval above zero (Table 3). In descriptive decay-sensitivity checks at the parent-technique level, a 1-year constant (0.400), a 3-year constant (0.400), and a hard 2-year window (0.398) all score close to recency's 0.395. At the sub-technique level (45 episodes across 31 groups), recency leads popularity by a smaller difference of +0.012 (0.185 against 0.173) with a 95% interval above zero (Tables 2 and 3).

### 4.2 Factorization shows no gain; the blend yields a small gain

At the parent-technique level in the primary window, factorization averages 0.304 Recall@20 against 0.342 for popularity (Table 2). The difference is -0.038 [-0.179, +0.077] with Holm $p = 0.578$ (H2). This result provides no evidence that factorization beats popularity, though the 95% upper bound of +0.077 still permits a positive gain. At Recall@10, factorization scores 0.150 and ranks last among the four ATT&CK forecasters (Table 2). Across the four descriptive factorization variants tuned on earlier transitions, parent-technique Recall@20 ranges from 0.283 to 0.333 (every variant scores below popularity).

At the parent-technique level in the primary window, the blend averages 0.408 Recall@20 against 0.395 for recency (Table 2). The difference is +0.014 [+0.005, +0.025]. In a post-plan breakdown, the blend beats recency in 8 episodes and trails in 1 while both forecasters tie in 34 episodes. Because the 95% lower bound lies above zero, we conclude under our planned rule that the blend adds a gain over recency. Because the 95% upper bound lies above 0.02, we cannot conclude that the gain falls below our 0.02 margin. In a post-plan check on the 23 episodes with five or more new links, blend minus recency stays positive at +0.026 [+0.010, +0.044]. At Recall@10, the blend scores 0.272 against 0.283 for recency (Table 2; post-plan difference -0.011 [-0.035, +0.006]). Planned secondary scaling checks show that the parent-technique gain depends on how we scale recency and technique similarity (Appendix B). When we fix the scaling and tune only $\lambda$ on earlier transitions, blend minus recency is -0.005 for rank percentile, +0.010 for min-max, and +0.019 for z-score. Replacing $\lambda$ with the planned group-size weight $n_g / (n_g + m)$ gives +0.001 [-0.014, +0.013] (Appendix B). Because the 95% upper bound lies below 0.02, that group-size variant adds less than the 0.02 margin. At the sub-technique level (45 episodes), the blend scores 0.198 against 0.185 for recency (+0.013 [-0.006, +0.031]; inconclusive under our planned rule, Table 2).

Our planned random-split comparison does not establish that a random split flatters factorization. Across the 30 primary groups on v20.0 at the parent-technique level, factorization minus popularity averages +0.033 under the random split and -0.088 in release order. The random-minus-release contrast is +0.120 [-0.003, +0.264], so its 95% lower bound falls below zero.

Taken together, Sections 4.1 and 4.2 show that researchers should compare any new forecaster for release-order ATT&CK links against recency and the blend rather than popularity alone.

### 4.3 TIE's report counts trail ATT&CK popularity because of the corpus

At the sub-technique level in the post-snapshot window ($t = 6$ to $9$), the decomposition keeps 23 episodes across 20 groups after dropping 2 episodes with no new link inside the shared vocabulary (Table 4). Across those 23 episodes, TIE's report counts minus ATT&CK popularity equals -0.088 [-0.193, -0.017]. The corpus step accounts for that deficit at -0.093 [-0.196, -0.025] with Holm $p = 0.044$, supporting H3. Both the vocabulary step (+0.009 [+0.002, +0.017]) and the age step (-0.004 [-0.015, +0.007]) are smaller than 0.01 in magnitude (Table 4). Because restricting to the shared vocabulary makes the gap slightly more negative rather than shrinking it, neither missing techniques nor snapshot age explains why TIE's report counts trail ATT&CK popularity. In the planned secondary decomposition at the parent-technique level (20 episodes across 18 groups after dropping 1 episode), the corpus step points in the same direction at -0.113 [-0.274, +0.004] with a 95% interval that crosses zero (Table 4).

In a post-plan breakdown of the sub-technique corpus step across those 23 episodes, TIE's report counts beat frozen v15.1 popularity in 2 episodes and trail in 10 while both forecasters tie in 11 episodes. One episode with a single new link supplies 47% of the corpus step. Without that episode, the corpus step remains below zero at -0.052 [-0.094, -0.012]. Without the three largest-effect episodes, the corpus step narrows to -0.032 [-0.073, +0.006] and its 95% interval crosses zero.

This deficit applies to TIE's report counts rather than to TIE factorization. In a descriptive comparison across all 25 post-snapshot sub-technique episodes, TIE factorization and ATT&CK popularity both average 0.201 Recall@20 (difference -0.000 [-0.032, +0.035]). Inside the shared vocabulary (23 episodes), TIE factorization scores +0.092 [+0.019, +0.204] above TIE's report counts (Table 4). In a post-plan check, the same single-link episode supplies 47% of that difference between TIE factorization and TIE's report counts.

On government advisories rather than ATT&CK catalogue updates, the sub-technique ordering flips. We score seven original-release CISA advisories that name an ATT&CK group, are absent from TIE's 6,236 reports, and were published after TIE's latest CISA source in early 2024 \cite{cisa2024apt40,cisa2024andariel,cisa2024foxkitten,cisa2024emberbear,cisa2025apt28,cisa2025salttyphoon,cisa2026dragonfly} (Appendix B). We score each advisory from the last ATT&CK release published before the advisory date. The targets are the techniques that the advisory attributes to the group and that the group lacked in that release. At the sub-technique level across those seven advisories, TIE's report counts average 0.121 Recall@20 against 0.066 for popularity and 0.065 for recency. In a post-plan check, one advisory (Dragonfly) supplies 61% of the lead of TIE's report counts over popularity. At the parent-technique level, recency leads at 0.305 against 0.259 for popularity and 0.241 for TIE's report counts (no reversal). Seven advisories provide an illustration rather than a statistical test. We interpret this contrast as consistent with TIE's report counts fitting advisory-style reports while ATT&CK popularity and recency fit ATT&CK catalogue updates.

## 5. Discussion and Limitations

A high Recall@20 score on ATT&CK releases does not by default indicate that a forecaster learned specifics to a named group. Recency, in our study, gives every group the same candidate order and differs across groups only by excluding techniques each group already has. In a post-plan check on the primary parent-technique episodes, pairs from the same release still share 7.7 of their top 20 candidates on average. Across those primary episodes, we found no evidence that factorization beats popularity (Section 4.2). The blend yielded a small gain over recency for parent techniques (Section 4.2). For sub-techniques, comparing the blend with recency proved inconclusive (Section 4.2). On post-snapshot sub-techniques inside the vocabulary shared by ATT&CK and TIE, TIE factorization scored above TIE's report counts in a secondary check (Section 4.3). Even in that check, one episode with a single new link supplied nearly half of TIE factorization's lead. Evaluators should therefore report how much a forecaster beats recency rather than reporting Recall@20 alone. Even a forecaster that beats recency might still succeed by ordering common techniques better across all groups rather than learning what sets one group apart.

Forecasters that count past links reflect what their source record has documented rather than what sets one group apart. On the primary parent-technique episodes, half of the top-20 hits that recency gained over popularity came from four Resource Development techniques (Section 4.1). On post-snapshot ATT&CK releases for sub-techniques, TIE's report counts trailed ATT&CK popularity mainly because of the report corpus rather than missing techniques or snapshot age (Section 4.3). On seven CISA advisories published after TIE's dataset update, TIE's report counts instead scored above ATT&CK popularity and recency for sub-techniques (Section 4.3; Table B3). Because seven advisories are too few for a hypothesis test, they only illustrate that contrast. One advisory supplied most of the lead that TIE's report counts held over ATT&CK popularity for sub-techniques (Section 4.3). For parent techniques on those same advisories, both recency and ATT&CK popularity still scored above TIE's report counts (Table B3). These results are consistent with each forecaster that counts past links reflecting the scope and timing of its source record. Teams and evaluators should therefore decide which type of threat reporting they want to forecast before choosing a forecaster or a baseline. When forecasting what MITRE will add in a later ATT&CK release, evaluators should compare new forecasters against recency and popularity. When forecasting sub-techniques in new CISA advisories, evaluators may also need to compare against TIE's report counts.

Even when evaluators choose the right baseline, our release-order benchmark serves as a screening check for forecasters rather than a guide to defensive coverage. Because ATT&CK group pages capture only a subset of open reporting \cite{attack_groups}, any forecaster built on ATT&CK tracks only part of open reporting rather than techniques an adversary keeps hidden. The gap between open reporting and hidden adversary techniques matters for the SL5 standard, which plans for state-level adversaries operating ahead of the public state of the art \cite{thiergart2026sl5}. Even inside ATT&CK, recency left most new links outside its top 20 (Section 4.1). Pooled across all 43 primary parent-technique episodes, recency placed 124 of the 382 new links in its top 20 and left 258 outside. Threat intelligence teams can still use the benchmark as a screening check when deciding whether to rely on an ATT&CK forecaster. If a forecaster fails to beat recency on later releases, a team can reject that forecaster before committing analyst time. When a forecaster does beat recency, teams still need to test whether its lists help analysts in practice. This screening check helps teams judge forecasters, not decide which techniques to detect first.

### Limitations

First, we score when MITRE publishes a new link rather than when a group adopts a technique (Section 3.1). Although the newest dated source cited by primary parent-technique new links predates the release by a median of 0.8 years, recency's lead can still reflect when MITRE curates reports rather than when a group adopts a technique. Second, three episodes containing 1, 2, and 4 new links supply 88.7% of recency's summed gain over popularity (Section 4.1). Without those three episodes, recency and popularity nearly tie at Recall@20 (Table A1). On post-snapshot sub-techniques, one episode with a single new link supplies 47% of the corpus step of TIE's report counts minus ATT&CK popularity (Section 4.3). When we remove the three largest episodes, the corpus step's 95% interval crosses zero. Third, we froze our analysis plan only after we had scored releases 10.1 through 20.0 in exploratory work (Appendix A). Because we saw those scores before fixing the plan, our intervals and p-values may be optimistic. Release 21 is therefore the first unseen test of the forecasts we committed from release 20.1. Fourth, we scored each forecaster offline on Recall@20 without measuring whether its top-20 lists help analysts in practice. Appendix A lists our full set of scope limits and assumptions in Table A1.

### Future Work

Three follow-up tests can check our findings on release 21, on language models, and with threat intelligence analysts. First, evaluators can score our committed release-20.1 forecasts once MITRE publishes ATT&CK release 21 (Code and Data). Those forecasts fix top-50 rankings for 174 groups across five forecasters before release 21 exists. Evaluators can therefore test whether recency still beats popularity at the parent-technique level on an unseen release. Second, evaluators can test whether language models that draft group profiles use knowledge specific to each named group. An evaluator can prompt a language model for a ranking of the techniques a group lacks in one release. The evaluator can score that ranking on new links MITRE adds after the model's training cutoff and compare that ranking against recency and the blend. Next, the evaluator can replace the group's name and known techniques in the prompt with another group's name and known techniques and prompt the model again. The evaluator then scores the new ranking against the original group's new links. If a high-scoring language model keeps a similar Recall@20 under the swapped prompt, its score does not show knowledge specific to the named group. Third, researchers can test with threat intelligence analysts whether higher Recall@20 helps analysts spot more defensive gaps. Researchers can give two analyst teams equal time and the same public ATT&CK data with top-20 lists from different forecasters. One team can use recency while the other uses a forecaster with higher Recall@20, such as the blend. Researchers can then compare how many defensive gaps each team spots using the two top-20 lists.

## 6. Conclusion

In release order, recency sets the bar for forecasting which parent techniques MITRE adds to a group next. Recency beat popularity on average, but three episodes with few new links supplied nearly all of recency's gain. For parent techniques, we found no evidence that factorization beats popularity, and our blend of recency and technique similarity yielded a small gain over recency. Recency gives every group the same candidate order after excluding techniques the group already has. A high Recall@20 score alone therefore does not show that a forecaster learned anything specific to a group. On sub-techniques after TIE's snapshot, TIE's report counts trailed ATT&CK popularity mainly because TIE draws on different reports and counts reports rather than groups. Threat intelligence teams should require a new ATT&CK forecaster to beat recency on later releases before committing analyst time. Passing this screening check shows how well a forecaster ranks what MITRE publishes, not what an adversary keeps hidden. We share the benchmark and forecasts committed from release 20.1 so that release 21 can test whether recency still leads.

## Code and Data

<!-- The repository stays private (organiser rule). Code, data and the benchmark files are shared through the Google Drive link given with the submission. -->

The repository stays private under the sprint rules. We share the forecasting code, analysis plan, result files, and standalone benchmark through the Google Drive archive linked with this submission. The SHA-256 checksum of `forecast/bench/MANIFEST.json` commits the benchmark files and the forward forecasts from ATT&CK release 20.1 before version 21 exists: `bb2fcac422ef3e6a7a2621f54ecb8a2a7793b7ca64eda631b263b5d5cdddc43f`. Every output ranks public ATT&CK technique IDs only, without procedures, exploits, or private telemetry (Appendix A.2).

## Author Contributions

Prayash Joshi is the sole author. The author designed the study, wrote the code and benchmark, verified every reported number and citation, and wrote the paper.

## References

<!-- Populated via BibTeX from submission/references.bib when porting to main.tex.
Pending citation cleanup in Section 1 before porting:
- [CISA AA23-320A] -> \cite{cisa2023scattered}
- [ATT&CK Design] -> \cite{strom2020attack}
- [ATT&CK Groups] -> \cite{attack_groups}
Also reconcile line 29 ("Figure 2") with the final exhibit for Section 4.3 (Table 4 or Figure 2), and confirm whether mezzi2025unreliable in references.bib is cited in Section 5. -->

## Appendix A. Limitations and Dual-Use / Ethical Considerations

<!-- Required: what the results do and do not establish; whether the method or outputs help an attacker more than a defender. -->

### What the results do and do not establish

What the results establish:
- Across the six primary Enterprise transitions at the parent-technique level (43 episodes, 30 groups), recency beats popularity on mean Recall@20 (0.395 against 0.342; difference +0.052, 95% CI [+0.010, +0.107], Holm p = 0.037).
- On those same episodes, tuned factorization shows no evidence of beating popularity (−0.038, 95% CI [−0.179, +0.077], Holm p = 0.578). A tuned blend of recency and technique similarity yields a small gain over recency (+0.014, 95% CI [+0.005, +0.025]).
- Across the four post-snapshot transitions at the sub-technique level, TIE's report counts trail ATT&CK popularity mainly because of which reports TIE counts and because it counts reports rather than groups (−0.093, 95% CI [−0.196, −0.025], Holm p = 0.044). This comparison covers 23 episodes from 20 groups, after dropping 2 of 25 episodes with no new links in TIE's vocabulary.

What the results do not establish:
- What any threat group will do next, or when a group adopted a technique.
- That an analyst performs better with any of these rankings, or which techniques a team should detect first.
- Anything about undisclosed capabilities held back by a threat group.
- How a language model would score on this benchmark.
- That a random split inflates factorization's difference over popularity relative to release order (+0.120 on parent techniques at release 20.0, 95% CI [−0.003, +0.264]; the interval includes zero).
- That recency beats TIE's report counts or TIE's factorization overall (neither was a planned comparison).

**Table A1.** Assumptions and what changes if each fails.

| We assume | What changes if it fails |
|---|---|
| MITRE's additions track current reporting | Recency's advantage over popularity describes curation timing only |
| The few high-gain episodes are typical | Recency and popularity nearly tie at Recall@20 (without the 3 best episodes: +0.006, 95% CI [−0.015, +0.029]; episodes with 5+ new links: +0.011, 95% CI [−0.026, +0.048]) |
| Precision does not rely on one large transition | Dropping 15.1 to 16.1 (14 of 43 episodes) moves the interval across zero (+0.056, 95% CI [−0.007, +0.140]) even though the mean rises |
| A top-20 shortlist fits the workflow | At Recall@50, recency trails popularity (0.625 against 0.669; −0.045, 95% CI [−0.121, +0.011]; the interval includes zero) |
| Design choices were not fitted to seen releases | Intervals and p-values are optimistic; release 21 provides the first unseen test |
| Vocabulary, age, then corpus is a fair step order | A different order could split TIE's report-count gap differently |
| Our TIE factorization fit represents MITRE's model | MITRE's shipped weights could score differently; TIE's report counts need no fit |
| Missing techniques matter little for TIE | 10% of post-snapshot new sub-technique links (35 of 352) fall outside TIE's vocabulary, capping TIE's recall |
| Enterprise groups are the right unit | Nothing follows for ATT&CK Mobile (2 primary group episodes), ICS (0 group episodes), or Software (85% of software entities tie at the parent-technique level on warm-up transitions) |

### Dual-use and misuse risk

These methods and outputs do not help an attacker more than a defender. They give defenders a modest testing advantage and give neither side sensitive operational detail. Every ranking orders public ATT&CK technique IDs without procedures, exploit code, targets, vulnerabilities, or tooling. Anyone can recompute the ATT&CK, TIE, and CISA rankings from public files. For defenders, the main benefit is a screening check that rejects weak forecasters before an analyst spends time on their shortlists.

Four risks remain, each with a mitigation:
- **Evasion.** An adversary could inspect a top-20 list and favor techniques outside it. That benefit is small because the list comes from public counts. Defenders should never treat a top-20 list as coverage, because 258 of the 382 new parent-technique links in our primary window fell outside recency's top 20.
- **Steering the record.** Planted or false-flag reporting shifts recency faster than popularity. Under a two-year decay constant, a new link carries roughly twelve times the weight of a five-year-old link ($e^{-5/2} \approx 0.08$). Operational tools should show popularity beside recency and link each recent addition to its source.
- **False confidence.** A ranking shown under a group's name can look like intelligence specific to that group. Because recency gives every group the same candidate order after excluding known techniques, a high rank is neither evidence of use nor grounds for attribution. Any display of these rankings should state plainly that they forecast what ATT&CK may add next.
- **Forward forecasts for catalogued groups.** Our forward forecasts from release 20.1 cover 174 ATT&CK group IDs. Every group is already publicly listed in ATT&CK, and the accompanying benchmark card states that the rankings are not operational hunting advice.

This risk balance would change if a forecaster used private telemetry or incident records rather than public catalogues.

### Data handling

All forecasting experiments use public sources only. We use 15 Enterprise ATT&CK STIX releases from 10.1 through 20.1 under MITRE's ATT&CK terms of use \cite{attack_stix_data}. We also use 11 Mobile and 11 ICS releases from 10.1 through 20.0 for episode counts under the same terms. In addition, we use TIE's published report dataset under the Apache-2.0 license \cite{ctid_tie_code} and public CISA cybersecurity advisories \cite{cisa2024apt40,cisa2024andariel,cisa2024foxkitten,cisa2024emberbear,cisa2025apt28,cisa2025salttyphoon,cisa2026dragonfly}. The benchmark stores technique IDs extracted from 11 CISA advisories. Those 11 include the seven original-release group advisories cited above, two revised group pages, and two public software advisories. The benchmark stores no advisory text and carries MITRE's copyright and license notice.

Every threat group and software family in our data is already publicly listed in ATT&CK or CISA advisories. The forecasting pipeline uses no personal data, no private telemetry, and no language-model calls. The three closed pilots excluded from the reported results also used public datasets only.

### Pre-existing versus sprint work

We adapted four items from the author's November 2026 Apart Research AI x Epistemics sprint repository: the ignore file, the license file, the project configuration, and a shared helper module containing path utilities and a wrapper that logs language-model calls. Only the three closed exploratory pilots used that wrapper. During this sprint, we added a temperature parameter to that wrapper. No forecasting, benchmark, or analysis script calls it.

Before 4 December 2026, this project held only reading and idea notes, with no code. Early in the sprint we ran three exploratory pilots that stopped under pre-set rules. On 5 December 2026, we selected the ATT&CK release-forecasting direction. We then built all forecasting code, results, and benchmark files during the sprint. The work ran in four steps: scoring releases 10.1 through 20.0 in exploration, freezing the analysis plan, running the planned comparisons, and running the checks added after the plan.

## Appendix B. Additional Protocol Details and Supplementary Tables

### Random-split comparison protocol

We run the random-split comparison on release 20.0 (primary) and release 14.1 (secondary) at both the parent-technique and sub-technique levels. For each group with at least two links, we hold out 20% of its links uniformly at random (rounded, at least one link) across five seeds (0 through 4). Software and campaign rows stay intact. A second random 20% holdout from each group's remaining training links serves as a validation set. We select the factorization settings (from the 64-setting grid in Section 3.2), the Bayesian personalized ranking settings, and the blend mixing weight by validation Recall@20, then refit on all training links.

For each primary-window group with at least two links in that snapshot, we compute factorization's difference over popularity in two ways: the group's mean difference across the five random-split seeds and its mean difference across its primary release-order episodes. We average the gap between those two per-group differences across groups with a 95% group bootstrap interval (2,000 draws). At the parent-technique level on release 20.0 (30 groups), factorization's difference over popularity averages +0.033 under the random split and −0.088 in release order (averaged equally across groups rather than across the 43 episodes). The gap is +0.120 (95% CI [−0.003, +0.264]). Because this interval includes zero, the planned rule does not establish that a random split inflates factorization's difference over popularity on these groups. The intervals for the three secondary checks also include zero. On release 14.1 parent techniques (27 groups), the gap is +0.058 (95% CI [−0.071, +0.204]). At the sub-technique level, the gap is +0.009 (95% CI [−0.043, +0.062]) on release 20.0 (31 groups) and +0.007 (95% CI [−0.048, +0.073]) on release 14.1 (28 groups).

### Supplementary tables

Table B1 reports per-transition sensitivity for recency minus popularity at the parent-technique level. Leaving out 15.1 to 16.1 (14 episodes) is the only removal that moves the bootstrap interval across zero. Table B2 compares the blend variants against recency on the primary window across score scalings and group-size weighting at both levels. Table B3 reports advisory-level Recall@20 for the seven CISA group advisories scored at original release. All seven were published after TIE's training dataset update on 22 March 2024, which predates its September 2024 repository commit. The benchmark files also include four further post-March-2024 advisories excluded from this summary because two are revised group pages and two cover software.

**Table B1.** Per-transition sensitivity of recency minus popularity (Recall@20, parent-technique level, primary window, post-hoc).

| Transition | Episodes | Difference | Leave-one-out [95% CI] |
|---|---|---|---|
| 14.1 -> 15.1 | 8 | +0.120 | +0.037 [+0.005, +0.074] |
| 15.1 -> 16.1 | 14 | +0.044 | +0.056 [−0.007, +0.140] |
| 16.1 -> 17.1 | 11 | +0.054 | +0.052 [+0.001, +0.124] |
| 17.1 -> 18.1 | 4 | −0.022 | +0.060 [+0.015, +0.117] |
| 18.1 -> 19.2 | 4 | +0.024 | +0.055 [+0.008, +0.116] |
| 19.2 -> 20.0 | 2 | +0.038 | +0.053 [+0.009, +0.110] |

**Table B2.** Blend variants against recency on the primary window (Recall@20; judged against the 0.02 margin in Section 3.3).

| Variant | R@20 | Diff | 95% CI |
|---|---|---|---|
| *Parent-technique level (43 episodes; Recency = 0.395)* | | | |
| Tuned blend (scaling, weight) | 0.408 | +0.014 | [+0.005, +0.025] |
| Group-size weighting $n_g / (n_g + m)$ | 0.395 | +0.001 | [−0.014, +0.013] |
| Rank-percentile scaling only | 0.389 | −0.005 | [−0.027, +0.010] |
| Min-max scaling only | 0.405 | +0.010 | [+0.002, +0.021] |
| Z-score scaling only | 0.413 | +0.019 | [+0.006, +0.032] |
| *Sub-technique level (45 episodes; Recency = 0.185)* | | | |
| Tuned blend (scaling, weight) | 0.198 | +0.013 | [−0.006, +0.031] |
| Group-size weighting $n_g / (n_g + m)$ | 0.193 | +0.008 | [−0.008, +0.024] |
| Rank-percentile scaling only | 0.193 | +0.009 | [−0.010, +0.027] |
| Min-max scaling only | 0.198 | +0.013 | [−0.006, +0.031] |
| Z-score scaling only | 0.194 | +0.009 | [−0.009, +0.026] |

**Table B3.** Seven CISA group advisories published after TIE's 22 March 2024 dataset update and scored at original release (illustration only, no hypothesis test; Recall@20 from the last ATT&CK release before publication). `Pop.` = popularity, `Rec.` = recency, `TIE cnt.` = TIE's report counts, `TIE fact.` = TIE factorization.

| Advisory | Group | Date | Rel. | Parent Pop. | Parent Rec. | Parent TIE cnt. | Parent TIE fact. | Sub. Pop. | Sub. Rec. | Sub. TIE cnt. | Sub. TIE fact. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| AA24-190A \cite{cisa2024apt40} | APT40 | 2024-07-08 | 15.1 | 0.190 | 0.190 | 0.238 | 0.381 | 0.111 | 0.083 | 0.083 | 0.111 |
| AA24-207A \cite{cisa2024andariel} | Andariel | 2024-07-25 | 15.1 | 0.389 | 0.500 | 0.278 | 0.222 | 0.043 | 0.087 | 0.174 | 0.043 |
| AA24-241A \cite{cisa2024foxkitten} | Fox Kitten | 2024-08-28 | 15.1 | 0.000 | 0.125 | 0.250 | 0.250 | 0.000 | 0.000 | 0.000 | 0.133 |
| AA24-249A \cite{cisa2024emberbear} | Ember Bear | 2024-09-05 | 15.1 | 0.261 | 0.348 | 0.130 | 0.130 | 0.091 | 0.091 | 0.068 | 0.045 |
| AA25-141A \cite{cisa2025apt28} | APT28 | 2025-05-21 | 17.1 | 0.231 | 0.231 | 0.231 | 0.308 | 0.143 | 0.143 | 0.190 | 0.167 |
| AA25-239A \cite{cisa2025salttyphoon} | Salt Typhoon | 2025-08-27 | 17.1 | 0.409 | 0.409 | 0.227 | 0.273 | 0.071 | 0.048 | 0.095 | 0.143 |
| AA26-194A \cite{cisa2026dragonfly} | Dragonfly | 2026-07-13 | 19.1 | 0.333 | 0.333 | 0.333 | 0.500 | 0.000 | 0.000 | 0.235 | 0.059 |
| Mean (n = 7) | | | | 0.259 | 0.305 | 0.241 | 0.295 | 0.066 | 0.065 | 0.121 | 0.100 |

## LLM Usage Statement

We ran no language models inside any forecasting, tuning, scoring, or benchmark script. Three closed exploratory pilots excluded from the reported results used language models. During this sprint, language models assisted with code, literature search, citation checks, outlines, figure and table formatting, and clarity edits. We chose the research direction and framing, wrote and revised the final text, and verified every number and citation against the frozen result files and primary sources.
