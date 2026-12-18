# Project 3: Phishing email triage (simulated lab)

> **Simulated lab.** The three emails are public sample files, not mail from a real company. Every address, IP address and website is defanged with [@] and [.].

**Status:** complete

## Source and safety

The samples come from "4 examples of phishing emails with fake login pages" on malware-traffic-analysis[.]net, post dated 2020-05-05. I used examples 01, 02 and 03. The site says to use it at your own risk. The recipient address in the samples is brad[@]malware-traffic-analysis[.]net.

I opened the .eml files only as plain text in TextEdit, never in a mail app. I did not click any link or open any attachment.

## Summary

I reviewed three phishing emails from malware-traffic-analysis[.]net (post dated 2020-05-05) in a simulated lab. In each email, the link goes to a website (servervirto[.]com[.]co, knu[.]edu[.]af and saonacollection[.]com) that does not match the sender's domain. I recommend first blocking those three websites and the three sender addresses at the mail gateway and web proxy, then searching mail, proxy and DNS logs for the same senders and any visit to those websites, and escalating if a visit is found.

## Indicators

| Sample | Sender address | Origin IP (bottom Received line) | Link website |
| --- | --- | --- | --- |
| 01 | sues[@]nnwifi[.]com | 94[.]100[.]31[.]27 | servervirto[.]com[.]co |
| 02 | noreply[@]domain[.]com | 38[.]68[.]46[.]250 | knu[.]edu[.]af |
| 03 | no_reply562[@]verify[.]com | 212[.]162[.]151[.]158 | saonacollection[.]com |

## Triage: sample 01

1. **Is it real?** Suspicious. The From line says `malware-traffic-analysis[.]net Support`, but the address is sues[@]nnwifi[.]com, and the bottom Received line shows the email first came from 94[.]100[.]31[.]27. Not shown: Return-Path, Authentication-Results, Received-SPF and DKIM-Signature are not present, so SPF, DKIM and DMARC could not be checked; who controls nnwifi[.]com.
2. **Is it serious?** The button says "Confirm ownership" and its href goes to servervirto[.]com[.]co, not nnwifi[.]com or the recipient's domain (proven). A second address, em[.]osanewsletter[.]com, appears in the same link (data-saferedirecturl); the file does not explain why. Suspected: if someone clicked, they could be taken to a fake page that asks for their login. The page was not opened.
3. **Who is affected?** The To line shows brad[@]malware-traffic-analysis[.]net. Whether the recipient clicked is not shown.
4. **Is it still happening?** Not shown. I would check the mail gateway for other emails from sues[@]nnwifi[.]com or with the same subject, and the web proxy and DNS logs for any visit to servervirto[.]com[.]co.

## Triage: sample 02

1. **Is it real?** Suspicious. The From line says `eMail Admin` with the address noreply[@]domain[.]com, and the only Received line shows the email first came from 38[.]68[.]46[.]250. Not shown: Return-Path, Authentication-Results, Received-SPF and DKIM-Signature are not present, so SPF, DKIM and DMARC could not be checked; who controls domain[.]com.
2. **Is it serious?** The link text shows "brad[@]malware-traffic-analysis[.]net Retrieve your mails", but the href goes to knu[.]edu[.]af (proven). Suspected: if someone clicked, they could be taken to a fake page that asks for their login. The page was not opened.
3. **Who is affected?** The To line shows brad[@]malware-traffic-analysis[.]net. Whether the recipient clicked is not shown.
4. **Is it still happening?** Not shown. I would check the mail gateway for other emails from noreply[@]domain[.]com or with the same subject, and the web proxy and DNS logs for any visit to knu[.]edu[.]af.

## Triage: sample 03

1. **Is it real?** Suspicious. The From line says `Email Service` with the address no_reply562[@]verify[.]com, and the bottom Received line shows the email first came from 212[.]162[.]151[.]158. Not shown: Return-Path, Authentication-Results, Received-SPF and DKIM-Signature are not present, so SPF, DKIM and DMARC could not be checked; who controls verify[.]com.
2. **Is it serious?** The link text is "Confirm" (and "Decline"), but both hrefs go to saonacollection[.]com, which is not verify[.]com (From), exclusivainternet[.]com[.]br (relay) or malware-traffic-analysis[.]net (recipient) (proven). Suspected: if someone clicked, they could be taken to a fake page that asks for their login. The page was not opened.
3. **Who is affected?** The To line shows brad[@]malware-traffic-analysis[.]net. Whether the recipient clicked is not shown.
4. **Is it still happening?** Not shown. I would check the mail gateway for other emails from no_reply562[@]verify[.]com or with the same subject, and the web proxy and DNS logs for any visit to saonacollection[.]com.

## ATT&CK mapping

| Tactic (why) | Technique (how) | Evidence |
| --- | --- | --- |
| Initial Access | Phishing: Spearphishing Link (T1566.002) | In each email, a link whose href goes to a website that does not match the sender's domain |

## Response

1. Save the evidence: the three .eml files and the header lines quoted above.
2. Block the three link websites and the three sender addresses at the mail gateway and web proxy.
3. Search the mail gateway for the same senders or subjects, and the proxy and DNS logs for any visit to the three websites.
4. If a visit is found, contain that user's account and machine first, reset the password, and escalate.

## Detection added

These are ideas. They were not tested, because this is a simulated lab with no live logs.

- Alert when an email's link website does not match the sender's domain.
- Alert on any proxy or DNS request to servervirto[.]com[.]co, knu[.]edu[.]af or saonacollection[.]com.

## Limitations

- Each email is one file. Whether anyone clicked, and whether more emails were sent, is not shown.
- Authentication lines are not present in the samples, so SPF, DKIM and DMARC could not be checked.
- I never opened the link pages, so what they do is suspected, not proven. Who controls each website is not shown.

## Lessons learned

**Proven vs suspected.** Proven: the From line says `eMail Admin <noreply[@]domain[.]com>` and the link website is knu[.]edu[.]af, which does not match the sender's domain. Suspected: if someone clicked, they could be taken to a fake page that asks for their login. The page was not opened. I can tell the difference because the Proven line is a line in the file that I can quote, but the Suspected line is about a page I never opened, so the file cannot show it.

**A mistake I repeated.** I kept giving the sentence near a link as the link text. For example, on sample 01 I wrote "To continue using your address, confirm your ownership", but the real link text was "Confirm ownership". The rule that fixes it: the link text is the words between `>` and `</A>` on the anchor tag line, and the real destination is the `href` in the same line.

**Next time.** I would check whether the email really came from the sender it claims. I would look in the email headers for the SPF, DKIM and DMARC results, which were not present in these samples. Whether the recipient clicked is not shown, and I would look in proxy and DNS logs to find out.
