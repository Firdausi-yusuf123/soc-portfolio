# Project 2: Brute force and password spraying hunt

- **Analyst:** Yusuf Firdausi Bala
- **Date:** 4 December 2026
- **Tool:** Splunk Enterprise (local install)
- **Data:** `practice_logins.log`, 145 simulated login events for host `web01`. All data is practice data. No real organisation is involved.

## Summary

I loaded 145 simulated login events into Splunk and searched them for password attacks. I found two different attacking addresses:

- **203.0.113.77** ran a **brute force attack** on one account (`admin`) and **got in**.
- **198.51.100.14** ran a **password spraying attack** across four accounts and **never got in**.

The first address is the urgent one, because the attack worked.

## Findings

### 1. Brute force that worked: 203.0.113.77

| Evidence | Value |
|---|---|
| Failed logins | 32, all on the account `admin` |
| Successful logins | 2, as `admin` on `web01` |
| First seen | 2026-12-01 13:41:10 |
| Successful logins at | 13:42:16 and 13:43:30 |
| Last seen | 2026-12-01 13:43:30 |
| Time active | 140 seconds |

Many failures from one source on one account, followed by a success, is the pattern of a brute force attack that worked. The attacker was inside the `admin` account within about 66 seconds of the first failed attempt.

![Search that flagged the brute force source](03-brute-force-flagged.png)

### 2. Password spraying that failed: 198.51.100.14

| Account | Failed attempts |
|---|---|
| admin | 8 |
| root | 7 |
| oracle | 6 |
| test | 4 |
| **Total** | **25** |

This source made 25 failed attempts spread across 4 accounts, with no account receiving more than 8. It had no successful logins. Spreading failures over many accounts is the pattern of password spraying. This contrasts with 203.0.113.77, which put all 32 of its failures on a single account.

![Failed attempts per account for 198.51.100.14](01-spray-accounts.png)

![Summary of accounts tried per source](02-spray-summary.png)

### 3. Other sources

The other addresses in the data each had only 1 to 3 failures, and some had a success afterwards. That looks like normal mistyped passwords and did not meet my detection rules.

## How I found it

Password spraying search (sources that tried 3 or more different accounts):

```
index=main status=failed
| stats dc(user) AS accounts_tried, count AS attempts by src_ip
| where accounts_tried>=3
```

Brute force that worked (5 or more failures and at least 1 success from the same source):

```
index=main
| stats count(eval(status="failed")) AS failed,
        count(eval(status="success")) AS success,
        earliest(_time) AS first_seen,
        latest(_time) AS last_seen by src_ip
| where failed>=5 AND success>=1
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"),
       last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
```

Time range was set to **All time**. The thresholds (3 accounts, 5 failures) are a trade-off: too high and real attacks are missed (false negatives), too low and normal users trigger alerts (false positives).

## Recommended actions

For 203.0.113.77 (urgent, the attack succeeded):

1. Preserve the evidence first: save the logs and screenshots.
2. Contain the affected system and account: isolate `web01` and disable or reset the `admin` account.
3. Review everything `admin` did on `web01` after 13:42:16.
4. Block 203.0.113.77 at the firewall.

For 198.51.100.14 (no access gained):

1. Block or monitor the address.
2. Check that the four targeted accounts have strong passwords, and consider removing or restricting unused accounts such as `test`.
3. Add an account lockout policy and multi-factor authentication.

Detection: keep both searches as saved alerts. Alert on one source trying 3 or more accounts, and on 5 or more failures followed by a success.

## Limitations

- The data is a small simulated sample, so the thresholds would need tuning on real traffic.
- Both attackers' IP addresses could be shared or spoofed in real life, so the address alone would not prove who is behind an attack.
- I did not have data beyond login events, so I cannot say what the attacker did after logging in.
