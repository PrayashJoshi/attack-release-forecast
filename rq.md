# Research Questions & Limitations
Written by: Prayash Joshi

### Title: Recency Sets the Bar: Forecasting Threat Group Techniques on Time-Ordered ATT&CK Releases

## Question
Can a threat group's next MITRE ATT&CK techniques be forecast from earlier ATT&CK releases, and which forecaster sets the bar when the test respects release order?

Each forecaster sees one ATT&CK Enterprise release and ranks the techniques a group does not yet have. It is scored on the group-technique links that first appear in the next release (Recall@20). Eleven releases, v10.1 to v20.0, give ten transitions; t = 0..3 are warm-up, t = 4..9 the primary window, and t = 6..9 the releases after the September 2024 snapshot of MITRE's Technique Inference Engine (TIE).

- RQ1: When a forecaster is scored on the group-technique links the next ATT&CK release adds, does counting groups with each link down-weighted by age (2-year decay) beat counting groups alone?
- RQ2: Tuned only on earlier releases, does a factorization beat popularity, and does a recency + item-similarity blend beat recency?
- RQ3: At sub-technique level, how much of MITRE TIE's gap to ATT&CK popularity on releases after its snapshot comes from its report corpus rather than its vocabulary or its age?
- Artifact: a benchmark (episodes, scorer, reference rankings, and a forecast from v20.1 made before v21) so any forecaster, including an LLM, can be scored the same way.

## Why it matters
Threat intelligence teams use ATT&CK group profiles to find defensive gaps and decide where to invest, but MITRE's group pages hold only a subset of open reporting and grow release by release. Tools such as MITRE's Technique Inference Engine (TIE), and increasingly AI-generated threat profiles, aim to fill in those missing links. Standard evaluations, however, hold out links from a single snapshot rather than testing on later releases.

For a defender deciding whether to rely on a forecaster (including teams protecting frontier AI developers under long-lead-time security standards such as SL5), a tool that only beats a static single-snapshot baseline can waste analyst hours on generic recommendations. Scoring forecasters in release order against a time-decayed count sets a cheap first check. A tool that cannot beat a group-agnostic recency list on later releases has not earned analyst time; any gain over that list is the part that can reflect knowledge about the specific adversary.

## Limitations
- **Publication event, not adversary adoption.** A new link records when MITRE published a technique from open reporting, not when a group started using it. Even an ideal forecaster of ATT&CK describes what becomes public, not undisclosed capabilities held back by a well-resourced adversary.
- **Small, uneven sample.** The primary parent-level window covers 30 groups (43 episodes), and the post-snapshot sub-technique window covers 21 groups (25 episodes; 20 groups and 23 episodes in the H3 decomposition after dropping episodes with no targets in TIE's vocabulary). Intervals are wide, and a few small episodes carry most of the average Recall@20 gains.
- **Seen test windows.** Transitions from v10.1 to v20.0 were scored in exploratory work before the analysis plan (`forecast/FREEZE.md`) was frozen, so v20.1 to v21 is the first unseen test.
- **Ranking quality only.** The test measures how well a forecaster ranks upcoming ATT&CK additions; it does not measure whether better lists help an analyst or which techniques a defender should detect first.
- **Scope and corpus bounds.** The benchmark covers ATT&CK Enterprise groups only, because Software, Mobile, and ICS yield too few eligible episodes or too few cases where recency and popularity differ. No LLM forecaster is scored here. TIE's factorization is our fit on its published report corpus, not MITRE's shipped weights. In addition, 10% of post-snapshot new sub-technique links fall outside TIE's vocabulary.
