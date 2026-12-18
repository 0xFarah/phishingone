# PhishingOne

PhishingOne is a small command line tool that reads a raw email file and tells you whether it looks like phishing, with the reasons listed one by one. It reads .eml files or plain RFC 822 text, and it works on a single file or a whole folder.

I built it as a portfolio project while applying for SOC analyst roles. It is not a product and it will not replace a mail gateway. I wanted to show that I understand what an analyst actually looks at when a suspicious email lands in the queue: who really sent it, whether the sender checks passed, where the links go, what is attached, and how the text tries to pressure the reader. I also wanted to measure how well those checks work on real data, including where they fail.

## How an email is analyzed

Each check adds a small weight to a score. The total decides the verdict: 0 to 1 is LOW RISK, 2 to 4 is SUSPICIOUS, and 5 or more is LIKELY PHISHING. Every finding is printed with its weight, so the verdict is never a black box. Findings about links and attachments are also mapped to MITRE ATT&CK, T1566.002 for links and T1566.001 for attachments.

### Headers

First I compare the domain in From with the domain in Reply-To. If they differ, any reply goes somewhere the reader did not expect. I do the same for Return-Path, but that one adds no points. It is still shown in the report, because it is useful context for an analyst.

Then I read the SPF, DKIM and DMARC results from the Authentication-Results header. These are the receiving server's verdict on whether the sender is really allowed to use that domain. I only penalize an explicit fail, softfail or permerror. A missing header, or a result of "none", adds nothing, because plenty of normal mail has no authentication results at all. I only read the top Authentication-Results header, since it was added by the last server in the chain and the lower ones could have been written by the sender. For DKIM, a single failed signature next to a passing one is ignored, because that happens with forwarded mail.

### Links

I pull every URL out of the plain text and the HTML parts. Then I flag four things. A link to a raw IP address, because real companies use domain names. A punycode domain (xn--), because it can hide look-alike letters. A known URL shortener, because it hides the real destination. And a host with three or more subdomains, like login.paypal.com.something.ru, which tries to make the start of the address look trusted. Each of these is counted once per email, not once per link.

### Attachments

For every attachment the tool prints the file name, the size and the SHA-256 hash, so an analyst can look the hash up elsewhere. It flags risky extensions such as .exe, .js, .vbs, .scr, .hta, .iso, .lnk, the macro formats .docm and .xlsm, and .html (often used for fake login pages). It also flags double extension tricks like invoice.pdf.exe, where the reader sees .pdf but the system runs .exe. The tool never opens or runs an attachment. It only reads the bytes to hash them.

### Language

Last, I count urgency words (urgent, immediately, expires, suspended, limited time and a few more) and credential words (password, verify, log in, confirm your and so on) in the subject and body. There are a few Arabic words in both lists too. Each different word counts once, and each group is capped at 3 points, so a long newsletter that repeats the word "account" does not get a huge score.

Final weights, for reference. SPF fail 2 (softfail and permerror 1), DKIM fail 2, DMARC fail 3, Reply-To mismatch 1, raw IP link 3, punycode link 3, shortener 2, many subdomains 1, risky attachment 3, double extension 4 on top of that, and 1 per language word up to 3 per group.

Here is a real output for one phishing email from the sample set (the subject and sender are left out here):

```
Score:   7   Verdict: LIKELY PHISHING

Findings:
  +2  SPF failed: spf=fail
  +2  DKIM failed: dkim=fail
  +3  Urgency words: urgent, expires, limited time
```

## How to run it

Everything uses the Python 3 standard library. The only extra package is requests, and only get_data.py needs it. I tested it on Python 3.12 on Windows 11.

1. Install the dependency: `pip install -r requirements.txt`
2. Download the samples: `python get_data.py`
3. Analyze one email: `python analyzer.py samples/tuning/phishing/sample-10197.eml`
4. Analyze a folder, one line per email: `python analyzer.py samples/tuning/phishing`
5. Save the results as JSON too: `python analyzer.py samples/tuning/legit --json report.json`
6. Run the evaluation: `python evaluate.py tuning` or `python evaluate.py test`

get_data.py downloads the emails and never stores them in git. If a download fails it prints the error and stops, so it never replaces missing data with anything made up. The evaluation also writes evaluation.csv. Note that these are real phishing emails with live links, so read the output and do not open the files in a mail client.

## Results

I use two separate sets, each with 50 phishing and 50 legitimate emails, sampled with different random seeds and with no file in both. I adjusted the weights once, looking only at the tuning set. Then I ran the final weights once on the test set, which I had not looked at. The test set is the main result.

An email counts as flagged if the verdict is SUSPICIOUS or LIKELY PHISHING.

| | Tuning set, before | Tuning set, after | Test set (final) |
|---|---|---|---|
| True positives | 20 | 24 | 28 |
| False negatives | 30 | 26 | 22 |
| False positives | 11 | 2 | 1 |
| True negatives | 39 | 48 | 49 |
| Detection rate | 40.0% | 48.0% | 56.0% |
| False positive rate | 22.0% | 4.0% | 2.0% |
| Precision | 64.5% | 92.3% | 96.6% |
| Accuracy | 59.0% | 72.0% | 77.0% |
| Detection, LIKELY PHISHING only | 10.0% | 16.0% | 14.0% |

The first run had too many false alarms. Nine of the 11 false positives had no signal except Reply-To and Return-Path both differing from From, which is normal for mailing list mail. So the tuning step lowered the Reply-To weight from 2 to 1, set the Return-Path weight from 1 to 0, and lowered both verdict thresholds by one (3 and 6 became 2 and 5) because scores had moved down. I tried 24 combinations of those values on the tuning set and picked one that cut false alarms without chasing the single best number.

The test set scored a bit better than the tuning set. With only 50 emails in each group, a gap like that is within what chance can produce, so I would not read anything into it.

The detection rate is the honest weak spot. Just over half of the phishing is caught, and almost all of that is at the SUSPICIOUS level. Most of what the tool catches is flagged because of failed authentication or pressure words, not because of one clear technical red flag.

## Limitations

The legitimate emails come from the SpamAssassin corpus and were written in 2002 and 2003, while the phishing emails are recent. That makes the result somewhat optimistic. In the tuning set, none of the 50 legitimate emails had an Authentication-Results header or an HTML part, while all 50 phishing emails had both. Modern legitimate mail looks different. It has authentication headers, HTML, tracking links and marketing language, and I expect more false alarms on it. My lower thresholds make that worse, since a normal newsletter can easily contain two of my words, like "verify" and "expires".

The data is also small. 50 and 50 per set gives rough numbers, and every percentage moves by 1 or 2 points for each email that changes sides. The phishing samples come from the first 1000 files the GitHub contents API returns for the phishing_pot email folder. That listing is cut off at 1000 entries and sorted by file name, so the sample is not a random draw from the whole collection and not the newest emails.

Many phishing emails get no findings at all. In the test run, 14 of the 22 missed phishing emails scored 0. When I looked at the ones with no findings in the tuning set, six of the ten were not in English (German, French, Dutch, Portuguese), and my word lists are English with a few Arabic words. Several others hid behind legitimate hosting such as Google Cloud Run, googleapis and imgur, so a domain based check has nothing to flag. Others were advertising style spam with no obvious technical red flag.

Smaller gaps. The domain comparison uses the last two labels instead of a real public suffix list. I do not compare the visible text of a link with where it actually points. Links inside HTML attachments are not extracted. Nothing is looked up online, so an unknown hash or domain tells you nothing. The raw IP, punycode, shortener, risky attachment and double extension checks never fired on the real samples, so I tested them with one email I built by hand for that purpose. That message was only used to check the code and is not part of the data or the results.

## What I would add next

- VirusTotal lookups for attachment hashes and link domains, so the SHA-256 values the tool already prints become useful.
- Lookalike domain detection, for example paypa1.com or a swapped letter, using edit distance against a list of brands.
- Comparing the visible text of a link with its real target, which is a classic phishing sign.
- Language detection and word lists for more languages, since non-English phishing was a big share of the misses.
- Modern legitimate emails in the evaluation, ideally from a real mailbox with consent, to fix the 2002 and 2003 bias.
- An HTML report with the findings, the attachment table and the ATT&CK mapping, which would be easier to hand to someone than console output.
