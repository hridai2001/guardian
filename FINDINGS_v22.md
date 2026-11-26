# Findings, version 22

**Status: final.** Two full cycles ran back to back on commit `b8122f1`, with nothing changed between them. Both
passed all 25 steps with no new issue, and `final_reports/` was built from the second.

## 1. What version 22 changed

| ID | Change | Tests |
| --- | --- | --- |
| W6 | A threat feed (CISA KEV, NVD, OTX, AbuseIPDB) that answers HTTP 5xx is retried up to twice, after 2 s and then 5 s. It fails as before if it still answers 5xx. A 4xx answer, a timeout or a network error fails at once. Any retry is named in the feed's message, e.g. "(after 1 retry: HTTP 502)". | `tests/test_v22.py`: 502 then success passes the feeds step; persistent 5xx fails it; 4xx (400, 401, 403, 404, 429) and network errors are not retried; every attempt has a timeout |
| - | Every retry attempt passes an explicit timeout (`b8122f1`). Bandit B113 flagged the first version (`4c61ff9`), which failed the bandit step in both cycles of the first v22 run. | as above |
| - | After the cycles, two formatting fixes to `tools/build_final_reports.py` only: a planted weakness with no reason no longer prints "()", and every folder in `final_reports/` is chmod 700 (files were already 600). Neither changes a cycle result. | 1 new test, 1 extended |

Tests: 411 test functions; 481 cases pass and 2 are skipped (480 in both cycles; the report-builder test was added after them). pyflakes, bandit and pip-audit
reported nothing.

## 2. The runs, in order

| Run | Commit | Result |
| --- | --- | --- |
| v22 first pair | `4c61ff9` | Both cycles failed only `bandit` (B113 in the new retry helper). My pre-commit check read only bandit's summary lines and missed the finding; I now check bandit's exit code. Every other step passed in both. |
| v22 second pair | `b8122f1` | Cycle 1 passed 24 steps, then the VM restarted during its secret scan; cycle 2 never ran. Not counted. |
| v22 third pair | `b8122f1` | Both cycles stopped at the preflight: no cloud credentials. They had been exported in the shell that died with the restart. No cloud call was made. HG restored them from their environment file. |
| **v22 final pair** | `b8122f1` | **Both cycles passed all 25 steps** (`logs/cycle_20261105_011149.log`, `logs/cycle_20261105_014916.log`; console `logs/cycles_v22d_console.log`). |

During the first pair the VM was slow, not GUARDIAN: the desktop's file-metadata service (`gvfsd-metadata`) held
1.1 GB, swap was full and the load average was 10 to 15. The flaws step took 1565 s instead of 113 s with identical
results. The slowdown was gone before the final pair (CPU benchmark 0.60 to 0.65 s).

## 3. The final pair

| | Cycle 1 | Cycle 2 |
| --- | --- | --- |
| Time (UTC, 4 Nov) | 21:11 - 21:49 | 21:49 - 22:27 |
| Steps passed | 25 / 25 | 25 / 25 |
| Clock at start (AWS / GCP / Azure) | 0.4 behind / 0.4 behind / 0.4 behind | 0.0 / 0.5 behind / 0.3 ahead |
| Clock at end | 0.3 ahead / 0.5 behind / 0.5 behind | 0.1 behind / 0.2 behind / 0.8 ahead |
| Misconfiguration scan AWS / GCP / Azure (findings) | 162 / 28 / 34 | 162 / 28 / 34 |
| Unknown controls | AZ-IAM-01 only (needs Entra ID P2; documented since v20) | same |
| Feeds KEV / NVD / OTX | 179 / 58 / ok, no retry needed | 179 / 58 / ok, no retry needed |
| Live hunt alerts AWS / GCP / Azure | 18 / 18 / 2 | 20 / 19 / 2 |
| GCP Stratus | 2/2, MTTD 296 s and 30 s (medium, expected administrator) | same |
| flaws.cloud | 918 alerts; 811 of 6257 episodes (0.130), MTTD median 216 s | identical |
| Secret scan | 0 matches | 0 matches |

The live alert counts rise from cycle to cycle because each cycle's own lab bursts stay inside the 72-hour look-back.
chrony lost its time source near the end of both cycles, as noted in v20; the clock checks against all three clouds
stayed within 0.8 s.

No feed answered 5xx during the final pair, so the retry was not exercised live; it is covered by the tests.

`NVD_API_KEY` was not set after the restart. NVD works without a key at a lower rate limit and returned 58 CVEs in
both cycles, the same as v21.

## 4. Effect of W5 on the labelled flaws.cloud result (first measured in v21, unchanged in v22)

| | v20 | v21 / v22 |
| --- | --- | --- |
| Episodes detected (all levels) | 791 of 6257 (0.126) | 811 of 6257 (0.130) |
| Level 3 / 5 / 6 | 445 / 77 / 269 | 462 / 77 / 272 |
| MTTD median (all levels) | 227 s | 216 s |
| Alerts | 894 | 918 |

## 5. Final definition, item by item

| Item | State |
| --- | --- |
| All tests pass; pyflakes, bandit, pip-audit clean | Met in both cycles of the final pair, and again after the builder fixes (tests, pyflakes, bandit) |
| Security review finds nothing unfixed | Met. Secret scan clean on exports, logs, the database and `final_reports/`; `final_reports/` is 700 / 600 and git-ignored |
| No failed or unknown check unexplained by a documented limitation | Met. AZ-IAM-01 (Entra ID P2) is documented |
| Two consecutive full live cycles, no new issue | Met (final pair, `b8122f1`) |
| Final reports complete for all three clouds | Met, with documented limitations: Azure has no labelled attack data (region policy blocked Stratus); GCP rests on two Stratus episodes under the expected administrator's login; flaws.cloud labels are author-derived |

## 6. Documented limitations carried into the final reports

- Azure: no detection rate or MTTD (no labelled attack could run in the Azure for Students subscription).
- GCP: 2 labelled episodes, both under HG's own login, so the expected-administrator label applies to both; the
  allowlist's protection against an unlisted principal is shown only by synthetic tests.
- GCP: the planted public bucket is not present and the planted service-account key is not seedable (organisation
  policy), so the GCP misconfiguration rate rests on 1 verified weakness.
- The `final_reports/` summaries name HG's Google login as the actor of the Stratus episodes, as the exports do. The
  folder is git-ignored; review before sharing outside the thesis.

## 7. Future work (not required for this thesis)

- A labelled attack under a distinct, non-administrator identity, to test the allowlist against a principal it should
  catch.
- W4: space Stratus techniques at least 10 minutes apart.
