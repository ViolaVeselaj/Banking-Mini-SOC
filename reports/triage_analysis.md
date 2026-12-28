# Alert Triage Analysis

**Scope:** Read-only review of five alerts and their linked `authentication_events` evidence from the existing synthetic dataset. These classifications are proposed analyst assessments for coursework, not automated decisions or confirmed real-world findings. All times below are the timestamps stored in the dataset; the source records do not include a timezone designation.

## Selected cases

### 1. ALT-287aa12841ddb13611691b3ab54c4f84 — R1 / MEDIUM

- **Alert:** 2020-02-03 12:50:12.181; source `66.68.155.15`; account `-4324475583306591935`; 5 related events.
- **Technical evidence:** Events 252, 355, 374, 389, and 456 are five failed logins from the same IP and account between 12:47:39.351 and 12:50:12.181. All five have `country=US`, `device_type=mobile`, `is_attack_ip=0`, and `is_account_takeover=0`. This source IP has exactly five events in the dataset, all failed logins for that account; there is no success on this source in the dataset.
- **Interpretation / proposed classification — Likely Benign:** A short run of failed attempts for only one account, with a consistent country/device profile, plausibly reflects an authorized user mistyping credentials. This is a hypothetical false-positive explanation, not a confirmed cause. No successful login, ownership data, or customer confirmation is available. The zero labels are only supplementary; they do not prove benign activity.
- **Recommended action:** Check customer or service-desk context and device ownership. Keep the assessment provisional and escalate if the customer denies the attempts or related telemetry becomes available.

### 2. ALT-38b17da7da5a30d227d86fc8f795e1c9 — R1 / MEDIUM

- **Alert:** 2020-02-03 14:00:44.487; source `209.236.125.82`; account field `3789338624439217787`; 5 related events.
- **Technical evidence:** Events 6387, 6389, 6392, 6396, and 6398 are five failures within about six seconds. The five records span three account IDs, all report US/mobile, and all have the dataset field `is_attack_ip=1`; each has `is_account_takeover=0`. Across the full dataset, this source has 20 records: 15 failures, 5 successes, and 3 accounts.
- **Interpretation / proposed classification — Suspicious:** The rapid failures across multiple accounts are consistent with automated attempts. The attack-IP value is a confirmed dataset label, not independently verified threat intelligence; these records do not prove an account was taken over.
- **Recommended action:** Review the source's successful logins and related session/application telemetry. Consider rate limiting or temporary source controls only through the applicable analyst policy.

### 3. ALT-ffcf4ddf93d2100d3706ce865e12712d — R2 / LOW

- **Alert:** 2020-02-03 16:47:00.443; source `51.174.128.128`; account field `-6396843341931821085`; 7 related events.
- **Technical evidence:** Events 20116, 20248, 20327, 20388, 20413, 20570, and 20584 are seven failed logins over about 4 minutes 54 seconds, against three distinct account IDs. All report BR/mobile; all have `is_attack_ip=0` and `is_account_takeover=0`. The source has 17 total records in the dataset (16 failures and 1 success) across three accounts.
- **Interpretation / proposed classification — Suspicious:** Several accounts targeted from one source fits account enumeration or credential-guessing behavior. Conversely, an approved shared egress or other common source remains plausible. The single success needs investigation; the available data does not identify it as authorized or unauthorized.
- **Recommended action:** Inspect the successful login and nearby sessions, then check whether the source is an approved shared egress/VPN and whether account owners recognize the attempts.

### 4. ALT-e03f0b09f5d6b3e4cc03cec44494b981 — R3 / HIGH

- **Alert:** 2020-02-04 04:55:13.835; source `66.248.237.143`; account `6284528728997198756`; 7 related events.
- **Technical evidence:** Evidence events 49369, 49385, 49397, 49444, 49448, 49468, and 49489 cover six failures followed by a success over about 4 minutes 30 seconds. Five of the failures and the success are for the alert account; one failure is against another account. Every linked record reports US/mobile and `is_attack_ip=1`; all have `is_account_takeover=0`.
- **Interpretation / proposed classification — Potential Incident:** A successful login following repeated failures, combined with the dataset's attack-IP label, supports a credible unauthorized-access hypothesis. The dataset does not label this event as account takeover, and the log evidence alone cannot establish actual account ownership or what occurred after login.
- **Recommended action:** Escalate for human review; validate with the account holder and inspect session, MFA, and banking audit records. If access is not recognized, recommend session revocation, credential reset, and suitable account safeguards under incident policy.

### 5. ALT-15053616665bd019b48e353a8a3d5c42 — R3 / HIGH

- **Alert:** 2020-02-03 19:46:30.393; source `10.3.114.218`; account `7355851505088954947`; 16 related events.
- **Technical evidence:** Evidence events 33375, 33379, 33383, 33768, 33841, 33915, 33970, 33996, 34002, 34012, 34017, 34021, 34035, 34039, and 34050 are 15 failures; event 34082 is a success. The activity spans about 9 minutes 58 seconds. The failures target account `-4324475583306591935`, while the success is for the alert account. All evidence reports France/mobile, with `is_attack_ip=0` and `is_account_takeover=0`. The IP is in private IPv4 space.
- **Interpretation / proposed classification — Suspicious:** The high failure volume and account switch warrant review. However, this R3 condition can be satisfied by shared source IP alone; the evidence does not show five failures to the successful account. A private shared gateway is a plausible alternative and its owner is unknown.
- **Recommended action:** Identify the private IP's gateway/NAT owner and correlate with internal application logs. Verify both account holders' activity before concluding that either account was compromised.

## Dataset-label cross-check

The read-only join of R3 alerts to all their supporting authentication events found **0 of 285 R3 alerts** with any linked event carrying `is_account_takeover=1`. The database contains two events with that label (event IDs 82874 and 82948, both successful logins at `10.4.1.162` on 2020-02-04); neither is linked as evidence to an R3 alert. This is a comparison to supplied dataset labels only, not proof that R3 behavior is safe or unsafe. The dataset's `is_attack_ip` and `is_account_takeover` values were not used to generate alerts or determine triage automatically.

## False-positive and assessment limitations

No benign explanation can be confirmed from these authentication rows alone. Case 1 is a **hypothetical** false-positive scenario (an authorized mobile user mistyping a password), assessed Likely Benign only provisionally based on the single-account, consistent-profile pattern. Device/account ownership, user reports, network context, session records, MFA outcomes, and banking activity logs are unavailable. All classifications should therefore receive human review; severity is the rule's assigned priority, not an incident verdict.
