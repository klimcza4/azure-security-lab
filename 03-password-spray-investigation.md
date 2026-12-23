# Lab 3: Password spray investigation (KQL)

**Date:** December 21, 2026
**Data:** Azure Data Explorer sample cluster `help`, database `SecurityLogs`, table `AuthenticationEvents`
**Queries:** [`kql/03-password-spray.kql`](../kql/03-password-spray.kql)

## Summary

One source IP made one sign-in attempt against each of 21 different accounts on `MAIL-SERVER01` between January 4 and 11, 2022, spaced hours apart, with a different, often impossible, user agent each time. 11 attempts succeeded. The pattern matches a low-and-slow **password spray**, and the 11 accounts that signed in should be treated as compromised.

## Investigation

### 1. Understand the data

```kusto
AuthenticationEvents
| take 10

AuthenticationEvents
| summarize count() by result
```

Columns: `timestamp`, `hostname`, `src_ip`, `user_agent`, `username`, `result`, `password_hash`. The `result` column holds two values: `Failed Login` and `Successful Login`.

### 2. Find sources touching many accounts

```kusto
AuthenticationEvents
| summarize Failures = countif(result contains "fail"),
            Successes = countif(result contains "success"),
            Users = dcount(username)
            by src_ip
| sort by Users desc
```

Most IPs touched a single account. One IP stood out: **21 users, 10 failures, 11 successes**.

### 3. Pivot on the suspect IP

```kusto
AuthenticationEvents
| where src_ip in (
    AuthenticationEvents
    | summarize Users = dcount(username) by src_ip
    | top 1 by Users desc
    | project src_ip)
| project timestamp, username, result, user_agent, hostname
| sort by timestamp asc
```

The subquery passes the suspect IP into the pivot, so it never has to be retyped.

## Findings

| Indicator | Observation | Why it matters |
|-----------|-------------|----------------|
| Target | Every attempt hit `MAIL-SERVER01` | Email access is a common first objective |
| Attempts per account | Exactly one try for each of 21 accounts | Spraying: one guess per user avoids account lockout |
| Timing | Spread over January 4-11, 2022, one to eight hours apart | Deliberately slow to stay under time-window alert thresholds |
| User agents | Different on every attempt, including Windows 95, Windows CE and Firefox 3.x with unusual locale codes | Randomized by an attack tool; no real 2022 user signs in to mail from Windows 95 |
| Outcome | 11 successful logins | Likely compromised mailboxes |

**Accounts that signed in:** mainks, lolarish, wijones, lodegregorio, gemanzanares, dopoorman, josmith, shmcginnis, kipaoletti, brharris, masullivan.

**Caveat:** many users behind one IP can be legitimate (office NAT or VPN). The faked user agents combined with exactly one attempt per account are what make this malicious. In production, confirm whether the IP belongs to the organization.

## Recommended response

1. Revoke sessions and reset passwords for the 11 accounts.
2. Check those mailboxes for new inbox and forwarding rules, and for mail sent after their compromise time (next step: the `Email` table).
3. Block the source IP (NSG, firewall or Conditional Access named location).
4. Hunt for other IPs using the same pattern.
5. Root cause: enforce MFA with Conditional Access; a sprayed password alone should not grant access.

## Detection idea

A short-window rule ("5 failures in 5 minutes") would miss this attack. Detect it over days instead:

```kusto
AuthenticationEvents
| where timestamp > ago(7d)
| summarize Users = dcount(username),
            Successes = countif(result contains "success"),
            Agents = dcount(user_agent)
            by src_ip
| where Users >= 10 and Agents >= 5
```

## Problems hit and lessons learned

- **`has` matches whole terms only.** `has "Fail"` never matched `Failed Login`; `contains "fail"` did. Both are case-insensitive.
- **Check the arguments, not just the syntax.** One version searched for the literal word "Contains", and another had the failure and success conditions swapped. Both ran without errors and returned wrong counts.
- **Never retype an IP.** A hand-typed IP returned zero rows. Passing the value with a subquery (`in (...)`) or `let` plus `toscalar()` removes the typo risk.
- **Shared clusters fail sometimes.** "Request aborted due to an internal service error" came from the free `help` cluster, not the query; rerunning or simplifying the query worked.
