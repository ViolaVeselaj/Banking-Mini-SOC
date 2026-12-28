# Incident Analysis: R3 Successful Login After Multiple Failures

**Case status:** Potential incident for analyst investigation; not a confirmed account compromise.

## 1. Incident Summary

Alert `ALT-e03f0b09f5d6b3e4cc03cec44494b981` is an R3 HIGH-severity alert in the simulated e-Banking platform. Six failed authentication events were followed by a successful login for account `6284528728997198756` from source IP `66.248.237.143` within approximately four and a half minutes. All seven alert evidence records carry the dataset's `is_attack_ip=1` label, but the successful login and failure records have `is_account_takeover=0`. This evidence warrants investigation, but does not establish unauthorized access.

All response actions in this report are recommendations only. No action was taken against a real system.

## 2. When

The alert timestamp is **2020-02-04 04:55:13.835** (source dataset time; no timezone is specified). The evidence activity begins at **04:50:44.101** and ends at the successful login at **04:55:13.835**.

## 3. Who / Where

- **Simulated application context:** Banking Mini-SOC's e-Banking login platform.
- **Account with successful login:** `6284528728997198756`.
- **Other account in evidence:** `-4324475583306591935` (one preceding failure).
- **Observed source:** `66.248.237.143`.
- **Dataset context on linked events:** Country `US`, device type `mobile`.
- **Dataset label:** `is_attack_ip=1` for linked evidence; `is_account_takeover=0` for linked evidence.

The account IDs are dataset identifiers. The records do not identify a real customer, source owner, or attacker.

## 4. Technical Evidence

The alert contains seven linked authentication events: six `FAILED_LOGIN` and one `SUCCESS_LOGIN`. Five of the six failed logins target the successful account. The final successful login is event **49489**. The dataset attack-IP label is a supplied field and is supplementary evaluation evidence, not independently verified threat intelligence. No linked event is marked as an account takeover.

In the whole dataset, this source IP has 14 authentication records: 11 failures, 3 successes, and 3 distinct accounts. The supplied records provide no session identifiers, MFA outcomes, customer confirmation, post-authentication actions, transaction history, or evidence that any account was actually used by an unauthorized person.

## 5. Incident Timeline

| Dataset timestamp | Event ID | Account | Event | Supplied labels |
|---|---:|---|---|---|
| 2020-02-04 04:50:44.101 | 49369 | `-4324475583306591935` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:51:25.031 | 49385 | `6284528728997198756` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:51:38.979 | 49397 | `6284528728997198756` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:53:28.937 | 49444 | `6284528728997198756` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:53:36.157 | 49448 | `6284528728997198756` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:54:21.874 | 49468 | `6284528728997198756` | FAILED_LOGIN | attack IP=1; account takeover=0 |
| 2020-02-04 04:55:13.835 | 49489 | `6284528728997198756` | SUCCESS_LOGIN | attack IP=1; account takeover=0 |

## 6. Potential Impact

If the success was unauthorized, an actor could potentially access the simulated banking account and view account information or attempt account functions available to that user. Depending on the platform's controls, unauthorized access could create risks to confidentiality and account integrity. The dataset does **not** show that financial transactions were initiated, that customer information was viewed or stolen, or that any monetary loss occurred. No impact is confirmed.

## 7. Containment

Recommended actions, subject to analyst validation and organizational policy:

1. Preserve the relevant authentication, session, and application logs and correlate them by account, source, and time.
2. Validate the login with the account holder through an established trusted channel.
3. If the activity is denied or corroborating evidence indicates compromise, consider revoking active sessions, temporarily restricting the account, and applying an appropriate source-level control.
4. Avoid blocking or locking an account solely because of this alert without validation; a legitimate shared source or other contextual explanation has not been ruled out.

## 8. Recovery

If unauthorized access is confirmed, recommended recovery includes resetting credentials through verified identity checks, requiring MFA re-enrollment or step-up authentication as appropriate, reviewing active sessions and account security settings, and restoring account access under the institution's recovery procedures. Review transaction and account audit records to determine whether any unauthorized changes or transactions occurred; none are established by this dataset. Any customer notification or remediation should follow applicable policy and legal requirements.

## 9. Prevention

Recommended controls for the simulated e-Banking platform include rate limiting and progressive delays for repeated failures, risk-based or step-up MFA after anomalous authentication activity, monitoring for rapid failures and success sequences, alert enrichment with trusted source and device context, secure session issuance and revocation, and customer notification of unfamiliar sign-ins. Detection thresholds and alert decisions should be calibrated and evaluated against representative data, without treating synthetic labels as operational ground truth.

## 10. Limitations

- This is a simulated, synthetic authentication dataset, not a live bank telemetry source.
- Dataset timestamps have no timezone designation; timezone is therefore not asserted.
- `is_attack_ip=1` is a dataset label, not external reputation validation; `is_account_takeover=0` is not proof that the account was safe.
- No R3 alert evidence in the database overlaps an event labelled `is_account_takeover=1` (0 of 285 R3 alerts); two such labelled successful events exist elsewhere in the database and are not evidence for this alert.
- The alert's R3 correlation may be by IP, account, or both; the linked evidence here includes a failure to a different account on the same IP.
- Identity ownership, customer confirmation, MFA, session data, post-login actions, transaction records, device identifiers, and business impact are unavailable. Consequently this remains a potential incident hypothesis requiring human review, not a finding of compromise or loss.
