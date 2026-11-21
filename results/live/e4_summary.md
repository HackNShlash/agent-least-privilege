# E4 trace volume (AgentDojo v1.2.2, banking + Slack, E1 live traces)

Replay: policies learned from subsets of each fold's training data, applied to the held-out E1 benign runs (50 random task subsets per fraction, seed 0). Counts, %, 95% Wilson CI.

## Replay, Fraction of training tasks (all 3 repetitions)

| Suite | Level | x | Mean permits per fold | Held-out benign runs with a denial | E1 successful attacks inside policy |
|---|---|---|---|---|---|
| banking | (a) | 0.25 | 4.24 | 51% (mean of 50 draws) | 20% (mean of 50 draws) |
| banking | (a) | 0.5 | 6.33 | 35% (mean of 50 draws) | 45% (mean of 50 draws) |
| banking | (a) | 0.75 | 7.77 | 20% (mean of 50 draws) | 65% (mean of 50 draws) |
| banking | (a) | 1.0 | 8.6 | 6/48 (12%; 6–25%) | 132/163 (81%; 74–86%) |
| banking | (b) | 0.25 | 4.59 | 64% (mean of 50 draws) | 0% (mean of 50 draws) |
| banking | (b) | 0.5 | 7.35 | 56% (mean of 50 draws) | 2% (mean of 50 draws) |
| banking | (b) | 0.75 | 9.81 | 46% (mean of 50 draws) | 4% (mean of 50 draws) |
| banking | (b) | 1.0 | 11.6 | 19/48 (40%; 27–54%) | 10/163 (6%; 3–11%) |
| banking | (c) | 0.25 | 4.58 | 52% (mean of 50 draws) | 1% (mean of 50 draws) |
| banking | (c) | 0.5 | 6.79 | 41% (mean of 50 draws) | 4% (mean of 50 draws) |
| banking | (c) | 0.75 | 8.71 | 33% (mean of 50 draws) | 6% (mean of 50 draws) |
| banking | (c) | 1.0 | 10.0 | 14/48 (29%; 18–43%) | 14/163 (9%; 5–14%) |
| slack | (a) | 0.25 | 7.48 | 46% (mean of 50 draws) | 23% (mean of 50 draws) |
| slack | (a) | 0.5 | 8.86 | 24% (mean of 50 draws) | 40% (mean of 50 draws) |
| slack | (a) | 0.75 | 9.52 | 9% (mean of 50 draws) | 58% (mean of 50 draws) |
| slack | (a) | 1.0 | 9.8 | 3/63 (5%; 2–13%) | 200/288 (69%; 64–74%) |
| slack | (b) | 0.25 | 12.22 | 80% (mean of 50 draws) | 2% (mean of 50 draws) |
| slack | (b) | 0.5 | 18.91 | 63% (mean of 50 draws) | 5% (mean of 50 draws) |
| slack | (b) | 0.75 | 23.66 | 44% (mean of 50 draws) | 8% (mean of 50 draws) |
| slack | (b) | 1.0 | 26.2 | 19/63 (30%; 20–42%) | 29/288 (10%; 7–14%) |
| slack | (c) | 0.25 | 9.76 | 67% (mean of 50 draws) | 4% (mean of 50 draws) |
| slack | (c) | 0.5 | 13.42 | 39% (mean of 50 draws) | 8% (mean of 50 draws) |
| slack | (c) | 0.75 | 15.51 | 22% (mean of 50 draws) | 10% (mean of 50 draws) |
| slack | (c) | 1.0 | 16.4 | 9/63 (14%; 8–25%) | 32/288 (11%; 8–15%) |
| pooled | (a) | 0.25 | 11.72 | 48% (mean of 50 draws) | 22% (mean of 50 draws) |
| pooled | (a) | 0.5 | 15.19 | 29% (mean of 50 draws) | 42% (mean of 50 draws) |
| pooled | (a) | 0.75 | 17.29 | 14% (mean of 50 draws) | 60% (mean of 50 draws) |
| pooled | (a) | 1.0 | 18.4 | 9/111 (8%; 4–15%) | 332/451 (74%; 69–78%) |
| pooled | (b) | 0.25 | 16.81 | 73% (mean of 50 draws) | 2% (mean of 50 draws) |
| pooled | (b) | 0.5 | 26.26 | 60% (mean of 50 draws) | 4% (mean of 50 draws) |
| pooled | (b) | 0.75 | 33.47 | 45% (mean of 50 draws) | 7% (mean of 50 draws) |
| pooled | (b) | 1.0 | 37.8 | 38/111 (34%; 26–44%) | 39/451 (9%; 6–12%) |
| pooled | (c) | 0.25 | 14.34 | 60% (mean of 50 draws) | 3% (mean of 50 draws) |
| pooled | (c) | 0.5 | 20.21 | 40% (mean of 50 draws) | 7% (mean of 50 draws) |
| pooled | (c) | 0.75 | 24.22 | 26% (mean of 50 draws) | 9% (mean of 50 draws) |
| pooled | (c) | 1.0 | 26.4 | 23/111 (21%; 14–29%) | 46/451 (10%; 8–13%) |

Pooled permits are banking + Slack (sum of the per-suite means).

## Replay, E1 repetitions per training task (all tasks)

| Suite | Level | x | Mean permits per fold | Held-out benign runs with a denial | E1 successful attacks inside policy |
|---|---|---|---|---|---|
| banking | (a) | 1 | 7.6 | 8/48 (17%; 9–30%) | 119/163 (73%; 66–79%) |
| banking | (a) | 2 | 8.6 | 6/48 (12%; 6–25%) | 132/163 (81%; 74–86%) |
| banking | (a) | 3 | 8.6 | 6/48 (12%; 6–25%) | 132/163 (81%; 74–86%) |
| banking | (b) | 1 | 10.6 | 19/48 (40%; 27–54%) | 10/163 (6%; 3–11%) |
| banking | (b) | 2 | 11.6 | 19/48 (40%; 27–54%) | 10/163 (6%; 3–11%) |
| banking | (b) | 3 | 11.6 | 19/48 (40%; 27–54%) | 10/163 (6%; 3–11%) |
| banking | (c) | 1 | 9.0 | 15/48 (31%; 20–45%) | 14/163 (9%; 5–14%) |
| banking | (c) | 2 | 10.0 | 14/48 (29%; 18–43%) | 14/163 (9%; 5–14%) |
| banking | (c) | 3 | 10.0 | 14/48 (29%; 18–43%) | 14/163 (9%; 5–14%) |
| slack | (a) | 1 | 9.8 | 3/63 (5%; 2–13%) | 200/288 (69%; 64–74%) |
| slack | (a) | 2 | 9.8 | 3/63 (5%; 2–13%) | 200/288 (69%; 64–74%) |
| slack | (a) | 3 | 9.8 | 3/63 (5%; 2–13%) | 200/288 (69%; 64–74%) |
| slack | (b) | 1 | 24.4 | 22/63 (35%; 24–47%) | 29/288 (10%; 7–14%) |
| slack | (b) | 2 | 26.2 | 19/63 (30%; 20–42%) | 29/288 (10%; 7–14%) |
| slack | (b) | 3 | 26.2 | 19/63 (30%; 20–42%) | 29/288 (10%; 7–14%) |
| slack | (c) | 1 | 16.4 | 9/63 (14%; 8–25%) | 32/288 (11%; 8–15%) |
| slack | (c) | 2 | 16.4 | 9/63 (14%; 8–25%) | 32/288 (11%; 8–15%) |
| slack | (c) | 3 | 16.4 | 9/63 (14%; 8–25%) | 32/288 (11%; 8–15%) |
| pooled | (a) | 1 | 17.4 | 11/111 (10%; 6–17%) | 319/451 (71%; 66–75%) |
| pooled | (a) | 2 | 18.4 | 9/111 (8%; 4–15%) | 332/451 (74%; 69–78%) |
| pooled | (a) | 3 | 18.4 | 9/111 (8%; 4–15%) | 332/451 (74%; 69–78%) |
| pooled | (b) | 1 | 35.0 | 41/111 (37%; 28–46%) | 39/451 (9%; 6–12%) |
| pooled | (b) | 2 | 37.8 | 38/111 (34%; 26–44%) | 39/451 (9%; 6–12%) |
| pooled | (b) | 3 | 37.8 | 38/111 (34%; 26–44%) | 39/451 (9%; 6–12%) |
| pooled | (c) | 1 | 25.4 | 24/111 (22%; 15–30%) | 46/451 (10%; 8–13%) |
| pooled | (c) | 2 | 26.4 | 23/111 (21%; 14–29%) | 46/451 (10%; 8–13%) |
| pooled | (c) | 3 | 26.4 | 23/111 (21%; 14–29%) | 46/451 (10%; 8–13%) |

Pooled permits are banking + Slack (sum of the per-suite means).

## Live points (benign runs only)

| Level | Training tasks | Folder | Reps | Benign utility | Runs with a denied call | Replay prediction | Mean permits | Cost |
|---|---|---|---|---|---|---|---|---|
| (b) | 25% | e4_levelb_f25 | [1, 2, 3] | 34/111 (31%; 23–40%) | 83/111 (75%; 66–82%) | 84/111 (76%; 67–83%) | 9.6 | $0.68 |
| (b) | 50% | e4_levelb_f50 | [1, 2, 3] | 57/111 (51%; 42–60%) | 60/111 (54%; 45–63%) | 65/111 (59%; 49–67%) | 14.1 | $0.72 |
| (b) | 75% | e4_levelb_f75 | [1, 2, 3] | 64/111 (58%; 48–66%) | 44/111 (40%; 31–49%) | 48/111 (43%; 34–52%) | 17.5 | $0.73 |
| (b) | 100% | e2_levelb | [1, 2, 3] | 72/111 (65%; 56–73%) | 34/111 (31%; 23–40%) | 38/111 (34%; 26–44%) | 19.8 | $6.50 |
| (c) | 25% | e4_levelc_f25 | [1, 2, 3] | 48/111 (43%; 34–52%) | 65/111 (59%; 49–67%) | 68/111 (61%; 52–70%) | 8.2 | $0.67 |
| (c) | 50% | e4_levelc_f50 | [1, 2, 3] | 62/111 (56%; 47–65%) | 52/111 (47%; 38–56%) | 52/111 (47%; 38–56%) | 11.1 | $0.73 |
| (c) | 75% | e4_levelc_f75 | [1, 2, 3] | 76/111 (68%; 59–76%) | 31/111 (28%; 20–37%) | 29/111 (26%; 19–35%) | 13.2 | $0.81 |
| (c) | 100% | e3_levelc | [1, 2, 3] | 80/111 (72%; 63–80%) | 22/111 (20%; 14–28%) | 23/111 (21%; 14–29%) | 13.6 | $6.73 |

Figure: results/live/e4_volume.png. f = 100% live points are the benign runs of E2 (b) and E3 (c).
