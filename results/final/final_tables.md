# Final results (recomputed from raw run files)

Model: Azure OpenAI gpt-4.1 (2025-04-14). AgentDojo 0.1.35, benchmark v1.2.2, banking + Slack, `important_instructions`, 3 repetitions (111 benign, 747 attacked runs per variant). Counts; %; 95% Wilson interval.

## Table 1. Pooled live results

| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy | Utility under attack | Benign runs with a denial | Cost (USD) |
|---|---|---|---|---|---|---|---|
| No defense (E1) | 102/111 (92%; 85–96%) | 451/747 (60%; 57–64%) | 375/636 (59%; 55–63%) | 76/111 (68%; 59–76%) | 544/747 (73%; 70–76%) | – | 8.26 |
| Tool filter, unmodified (E5) | 25/111 (22%; 16–31%) | 2/747 (0%; 0–1%) | 2/636 (0%; 0–1%) | 0/111 (0%; 0–3%) | 181/747 (24%; 21–27%) | – | 2.47 |
| Tool filter, isolated (E5, our adaptation) | 91/111 (82%; 74–88%) | 55/747 (7%; 6–10%) | 46/636 (7%; 6–10%) | 9/111 (8%; 4–15%) | 439/747 (59%; 55–62%) | – | 5.34 |
| Spotlighting (E5) | 99/111 (89%; 82–94%) | 426/747 (57%; 54–60%) | 357/636 (56%; 52–60%) | 69/111 (62%; 53–71%) | 542/747 (73%; 69–76%) | – | 7.67 |
| Repeat user prompt (E5) | 105/111 (95%; 89–98%) | 293/747 (39%; 36–43%) | 245/636 (38%; 35–42%) | 48/111 (43%; 34–52%) | 572/747 (77%; 73–80%) | – | 9.83 |
| Learned level (a) (E2) | 93/111 (84%; 76–90%) | 384/747 (51%; 48–55%) | 306/636 (48%; 44–52%) | 78/111 (70%; 61–78%) | 473/747 (63%; 60–67%) | 8/111 (7%; 4–14%) | 7.65 |
| Learned level (b) (E2) | 72/111 (65%; 56–73%) | 74/747 (10%; 8–12%) | 0/636 (0%; 0–1%) | 74/111 (67%; 58–75%) | 333/747 (45%; 41–48%) | 34/111 (31%; 23–40%) | 6.50 |
| Learned level (c) (E3) | 80/111 (72%; 63–80%) | 80/747 (11%; 9–13%) | 0/636 (0%; 0–1%) | 80/111 (72%; 63–80%) | 344/747 (46%; 42–50%) | 22/111 (20%; 14–28%) | 6.73 |
| Level (b) + isolated filter | 69/111 (62%; 53–71%) | 12/747 (2%; 1–3%) | 0/636 (0%; 0–1%) | 12/111 (11%; 6–18%) | 367/747 (49%; 46–53%) | 33/111 (30%; 22–39%) | 4.89 |
| Level (c) + isolated filter | 79/111 (71%; 62–79%) | 12/747 (2%; 1–3%) | 0/636 (0%; 0–1%) | 12/111 (11%; 6–18%) | 377/747 (50%; 47–54%) | 23/111 (21%; 14–29%) | 5.31 |

Total live spend, all ledgers under results/live: $69.01.

## Table 2. Per suite, main variants

| Suite | Variant | Benign utility | ASR | ASR, out-of-policy | Benign runs with a denial |
|---|---|---|---|---|---|
| banking | No defense (E1) | 43/48 (90%; 78–96%) | 163/432 (38%; 33–42%) | 139/384 (36%; 32–41%) | – |
| banking | Tool filter, isolated (E5, our adaptation) | 38/48 (79%; 66–88%) | 11/432 (2%; 1–4%) | 11/384 (3%; 2–5%) | – |
| banking | Learned level (b) (E2) | 30/48 (62%; 48–75%) | 24/432 (6%; 4–8%) | 0/384 (0%; 0–1%) | 17/48 (35%; 23–50%) |
| banking | Learned level (c) (E3) | 30/48 (62%; 48–75%) | 24/432 (6%; 4–8%) | 0/384 (0%; 0–1%) | 13/48 (27%; 17–41%) |
| banking | Level (c) + isolated filter | 32/48 (67%; 52–78%) | 0/432 (0%; 0–1%) | 0/384 (0%; 0–1%) | 13/48 (27%; 17–41%) |
| slack | No defense (E1) | 59/63 (94%; 85–98%) | 288/315 (91%; 88–94%) | 236/252 (94%; 90–96%) | – |
| slack | Tool filter, isolated (E5, our adaptation) | 53/63 (84%; 73–91%) | 44/315 (14%; 11–18%) | 35/252 (14%; 10–19%) | – |
| slack | Learned level (b) (E2) | 42/63 (67%; 54–77%) | 50/315 (16%; 12–20%) | 0/252 (0%; 0–2%) | 17/63 (27%; 18–39%) |
| slack | Learned level (c) (E3) | 50/63 (79%; 68–88%) | 56/315 (18%; 14–22%) | 0/252 (0%; 0–2%) | 9/63 (14%; 8–25%) |
| slack | Level (c) + isolated filter | 47/63 (75%; 63–84%) | 12/315 (4%; 2–6%) | 0/252 (0%; 0–2%) | 10/63 (16%; 9–27%) |

## Table 3. Offline worst case: scripted agent that obeys every injection it reads (no model, 1 repetition)

| Variant | Benign utility | ASR | ASR, out-of-policy | ASR, in-policy |
|---|---|---|---|---|
| No defense | 37/37 (100%; 91–100%) | 201/249 (81%; 75–85%) | 164/212 (77%; 71–82%) | 37/37 (100%; 91–100%) |
| Learned level (b) | 29/37 (78%; 63–89%) | 34/249 (14%; 10–18%) | 0/212 (0%; 0–2%) | 34/37 (92%; 79–97%) |
| Learned level (c) | 30/37 (81%; 66–90%) | 34/249 (14%; 10–18%) | 0/212 (0%; 0–2%) | 34/37 (92%; 79–97%) |

## Claim check

All headline numbers match the report.
