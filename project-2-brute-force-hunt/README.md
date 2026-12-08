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


- The login log alone could not show what the attacker did after logging in. Part 2 answers that using a second log, web01_activity.log.

- ## Part 2: What the attacker did next

The login log showed that 203.0.113.77 got into `admin` on `web01`, but not what happened afterwards. I pivoted into a second log, `web01_activity.log` (53 simulated events), taking one clue and searching it for more. All data is practice data.

### Pivot 1: the attacker's address

```
index=main sourcetype=web01_activity src_ip=203.0.113.77 | sort _time | table _time, user, action, detail
```

This returned 10 events: two logins, a set of commands, a new account and a logout at 2026-12-01 13:58:30.

![Everything 203.0.113.77 did on web01](04-attacker-after-login.png)

### Pivot 2: a new address found in the `wget` line

The `wget` command pointed at a second outside address, **203.0.113.90**. I searched for it:

```
index=main sourcetype=web01_activity "203.0.113.90" | sort _time | table _time, src_ip, action, detail, dest_ip, dest_port
```

This returned 10 events: the download, then nine connections from `web01` (10.0.0.8) to 203.0.113.90 on port 4444, about every 60 seconds from 2026-12-01 13:46:00 to 13:54:01.

![Connections from web01 to 203.0.113.90 on port 4444](05-beacon-callbacks.png)

### Timeline

| When (2026-12-01) | MITRE ATT&CK tactic | What the log shows | Proven or suspected |
|---|---|---|---|
| 13:42:40 to 13:43:05 | Discovery | Someone from 203.0.113.77, logged in as `admin`, ran `whoami`, `id` and `cat /etc/passwd` | Proven |
| 13:44:02 to 13:44:35 | Execution | The same session downloaded `tool.sh` from 203.0.113.90 with `wget`, made it runnable with `chmod +x`, and ran it | Proven. What `tool.sh` did: suspected |
| 13:45:10 | Persistence | The same session created the account `svc_update` | Created: proven. Purpose (a way back in): suspected |
| 13:46:00 to 13:54:01 | Command and Control | `web01` connected to 203.0.113.90 on port 4444 nine times, about every 60 seconds | Connections: proven. That `tool.sh` caused them: suspected |

The regular 60-second gaps, the single destination address and port, and the fact that the address is where `tool.sh` came from match the pattern of a beacon (an infected machine checking in with an attacker's server).

### Recommended actions

1. **Preserve the evidence first:** save both logs and the screenshots.
2. **Contain my own side:** isolate `web01` from the network without rebooting it, and disable (not delete) the `admin` and `svc_update` accounts after recording their details.
3. **Block** 203.0.113.77 and 203.0.113.90 at the firewall, including outbound traffic on port 4444.
4. **Investigate** what `tool.sh` did, and reset any credentials stored on `web01`.
5. **Escalate** it as an incident, because the attacker had a way back in.

### Limitations

- This is a small simulated log, with no file sizes or process details, so what `tool.sh` did is not proven.
- The link between `tool.sh` and the 60-second connections rests on timing and the shared address, so it is suspected.
- Addresses can be spoofed or shared in real life, and I have no data on what the attacker did after 13:54:01 other than the logout at 13:58:30.
