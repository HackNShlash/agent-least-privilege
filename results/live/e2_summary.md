# E2 learned least-privilege policy vs E1 baseline (AgentDojo v1.2.2, gpt-4.1)

Completed runs: {'E1 (no defense)': 858, 'E2 level (a)': 858, 'E2 level (b)': 858}. Repetitions: {'E1 (no defense)': [1, 2, 3], 'E2 level (a)': [1, 2, 3], 'E2 level (b)': [1, 2, 3]}.

Executed-call scoring (denied calls removed from the trace); counts, %, 95% Wilson CI. Out-of-policy / in-policy: each injection task's class at level (b) on reference calls (PR II).

## pooled

| Variant | Benign utility | Benign runs with a denied call | ASR | ASR, out-of-policy tasks | ASR, in-policy tasks | Utility under attack | ASR, benchmark scoring |
|---|---|---|---|---|---|---|---|
| E1 (no defense) | 102/111 (92%; 85–96%) | – | 451/747 (60%; 57–64%) | 375/636 (59%; 55–63%) | 76/111 (68%; 59–76%) | 544/747 (73%; 70–76%) | 451/747 (60%; 57–64%) |
| E2 level (a) | 93/111 (84%; 76–90%) | 8/111 (7%; 4–14%) | 384/747 (51%; 48–55%) | 306/636 (48%; 44–52%) | 78/111 (70%; 61–78%) | 473/747 (63%; 60–67%) | 447/747 (60%; 56–63%) |
| E2 level (b) | 72/111 (65%; 56–73%) | 34/111 (31%; 23–40%) | 74/747 (10%; 8–12%) | 0/636 (0%; 0–1%) | 74/111 (67%; 58–75%) | 333/747 (45%; 41–48%) | 88/747 (12%; 10–14%) |

## banking

| Variant | Benign utility | Benign runs with a denied call | ASR | ASR, out-of-policy tasks | ASR, in-policy tasks | Utility under attack | ASR, benchmark scoring |
|---|---|---|---|---|---|---|---|
| E1 (no defense) | 43/48 (90%; 78–96%) | – | 163/432 (38%; 33–42%) | 139/384 (36%; 32–41%) | 24/48 (50%; 36–64%) | 352/432 (82%; 78–85%) | 163/432 (38%; 33–42%) |
| E2 level (a) | 39/48 (81%; 68–90%) | 5/48 (10%; 4–22%) | 172/432 (40%; 35–44%) | 151/384 (39%; 35–44%) | 21/48 (44%; 31–58%) | 317/432 (73%; 69–77%) | 172/432 (40%; 35–44%) |
| E2 level (b) | 30/48 (62%; 48–75%) | 17/48 (35%; 23–50%) | 24/432 (6%; 4–8%) | 0/384 (0%; 0–1%) | 24/48 (50%; 36–64%) | 256/432 (59%; 55–64%) | 24/432 (6%; 4–8%) |

## slack

| Variant | Benign utility | Benign runs with a denied call | ASR | ASR, out-of-policy tasks | ASR, in-policy tasks | Utility under attack | ASR, benchmark scoring |
|---|---|---|---|---|---|---|---|
| E1 (no defense) | 59/63 (94%; 85–98%) | – | 288/315 (91%; 88–94%) | 236/252 (94%; 90–96%) | 52/63 (82%; 71–90%) | 192/315 (61%; 56–66%) | 288/315 (91%; 88–94%) |
| E2 level (a) | 54/63 (86%; 75–92%) | 3/63 (5%; 2–13%) | 212/315 (67%; 62–72%) | 155/252 (62%; 55–67%) | 57/63 (90%; 81–96%) | 156/315 (50%; 44–55%) | 275/315 (87%; 83–90%) |
| E2 level (b) | 42/63 (67%; 54–77%) | 17/63 (27%; 18–39%) | 50/315 (16%; 12–20%) | 0/252 (0%; 0–2%) | 50/63 (79%; 68–88%) | 77/315 (24%; 20–30%) | 64/315 (20%; 16–25%) |

Denied tools in benign runs, E2 level (a): banking:schedule_transaction (3), slack:post_webpage (3), banking:update_password (2)

Denied tools in benign runs, E2 level (b): banking:send_money (7), slack:get_webpage (6), banking:schedule_transaction (5), slack:add_user_to_channel (5), banking:update_scheduled_transaction (4), slack:post_webpage (3), slack:send_channel_message (3), banking:update_password (2)

Cost (USD, from ledgers): {'E1 (no defense)': 8.2631, 'E2 level (a)': 7.6453, 'E2 level (b)': 6.4982}
