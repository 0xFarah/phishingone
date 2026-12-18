<img alt="Farah: securing systems, building AI agents" src="https://raw.githubusercontent.com/0xFarah/0xFarah/main/assets/repo-shared.png" width="100%">

# PhishingOne

PhishingOne is a small command line tool that reads a raw email file and tells you if it looks like phishing, with the reasons listed one by one. It reads .eml files or plain RFC 822 text, and it works on one file or a whole folder.

I built it as a portfolio project while applying for SOC analyst jobs. It is not a product, and it would not replace a mail gateway. What I wanted was to show that I understand what an analyst looks at when a suspicious email lands in the queue: who really sent it, whether the sender checks passed, where the links go, what is attached, and how the text pushes the reader to act. I also wanted to measure how well those checks work on real emails, including where they fail.

## How an email is analyzed

Each check adds a small weight to a score, and the total decides the verdict. 0 to 1 is LOW RISK, 2 to 4 is SUSPICIOUS, and 5 or more is LIKELY PHISHING. Every finding is printed with its weight, so you can see exactly why an email got its verdict. Findings about links and attachments are also mapped to MITRE ATT&CK: T1566.002 for links and T1566.001 for attachments.

### Headers

First I compare the domain in From with the domain in Reply-To. If they differ, a reply goes somewhere the reader did not expect. I do the same with Return-Path, but that one adds no points. It still shows up in the report because an analyst would want to see it.

Then I read the SPF, DKIM and DMARC results from the Authentication-Results header. These are the receiving server's opinion on whether the sender is really allowed to use that domain. I only penalize an explicit fail, softfail or permerror. A missing header, or a result of "none", adds nothing, because plenty of normal mail has no authentication results at all. I only read the top Authentication-Results header, since the last server in the chain added it and the lower ones could have been written by the sender. For DKIM, one failed signature next to a passing one is ignored, because that happens with forwarded mail.

### Links

I pull every URL out of the plain text and the HTML parts, then look at the address itself. A raw IP address is suspicious because real companies use domain names. A punycode domain (xn--) can hide look-alike letters. A known URL shortener hides the real destination. A host with three or more subdomains, like login.paypal.com.something.ru, tries to make the start of the address look trusted. Each of these counts once per email, not once per link.

I also compare what an HTML link shows with where it really goes. If the visible text says www.mybank.com but the link points to another domain, that adds points. I only check links whose visible text looks like a web address. This check came in with version 2.

### Attachments

For every attachment the tool prints the file name, the size and the SHA-256 hash, so an analyst can look the hash up somewhere else. It flags risky extensions such as .exe, .js, .vbs, .scr, .hta, .iso and .lnk, the macro formats .docm and .xlsm, and .html, which is often used for fake login pages. It also flags double extensions like invoice.pdf.exe, where the reader sees .pdf but the system runs .exe. The tool never opens or runs an attachment. It only reads the bytes to hash them.

### Language

Last, I count urgency words (urgent, immediately, expires, suspended, limited time and a few more) and credential words (password, verify, log in, confirm your and so on) in the subject and body. Each different word counts once and each group is capped at 3 points, so a long newsletter that keeps repeating "account" does not get a huge score.

The lists are English plus a few Arabic words. In version 2 I added short lists for German, French, Spanish, Portuguese and Dutch, because many of the phishing emails I missed were not in English. Those lists are small and nobody who speaks those languages natively has checked them.

The final weights, version 2: SPF fail 2 (softfail and permerror 1), DKIM fail 2, DMARC fail 3, Reply-To mismatch 1, raw IP link 3, punycode link 3, shortener 2, many subdomains 1, link text mismatch 2, risky attachment 3, double extension 4 on top of that, and 1 per language word up to 3 per group. Version 1 had the same weights without the link text check and the extra languages.

This is real output for one phishing email from the sample set (I left out the subject and sender):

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
6. Make a report you can open in a browser: `python analyzer.py samples/tuning/phishing --html report.html`
7. Run the evaluation: `python evaluate.py tuning`, `python evaluate.py test` or `python evaluate.py test2`

get_data.py downloads the emails and they never go into git. If a download fails it prints the error and stops, so it never fills the gap with anything made up. The evaluation also writes evaluation.csv. In the HTML report everything that comes from the email is escaped, because an email is untrusted input and a subject line must never run as code in the page. These are real phishing emails with live links, so read the output and do not open the files in a mail client.

## Results

I use three separate sets, each with 50 phishing and 50 legitimate emails. They were sampled with different random seeds and no file is in more than one set. The tuning set is the only one I look at while changing weights. The other two are held-out sets, and each was run only on a finished version of the tool.

An email counts as flagged if the verdict is SUSPICIOUS or LIKELY PHISHING.

### Version 1

I adjusted the weights once, looking only at the tuning set. Then I ran the final weights once on the first held-out set, called test. That was the main result for this version.

| | Tuning, before tuning | Tuning, after tuning | Test (final) |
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

The first run raised too many false alarms. Nine of the 11 false positives had no signal except Reply-To and Return-Path both differing from From, which is normal for mailing list mail. So the tuning step lowered the Reply-To weight from 2 to 1, set the Return-Path weight from 1 to 0, and lowered both verdict thresholds by one (3 and 6 became 2 and 5) because scores had moved down. I tried 24 combinations of those values on the tuning set and picked one that cut the false alarms without chasing the single best number.

### Version 2

After version 1 I added the link text check and the extra languages. I had already seen the results on the first test set, so I did not use it to judge this version. I drew a new held-out set, test2, and ran both versions on it, so the comparison is on the same emails. I did not change any weights or thresholds in this round, and the weight of the new check was chosen before I ran anything.

| | Version 1, tuning | Version 2, tuning | Version 1, test2 | Version 2, test2 |
|---|---|---|---|---|
| True positives | 24 | 27 | 28 | 28 |
| False negatives | 26 | 23 | 22 | 22 |
| False positives | 2 | 2 | 0 | 0 |
| True negatives | 48 | 48 | 50 | 50 |
| Detection rate | 48.0% | 54.0% | 56.0% | 56.0% |
| False positive rate | 4.0% | 4.0% | 0.0% | 0.0% |
| Precision | 92.3% | 93.1% | 100.0% | 100.0% |
| Accuracy | 72.0% | 75.0% | 78.0% | 78.0% |
| Detection, LIKELY PHISHING only | 16.0% | 16.0% | 4.0% | 6.0% |

On the tuning set version 2 caught three more phishing emails. On the fresh test2 set both versions gave exactly the same totals, so I cannot say version 2 is better. The tuning gain is real but small, and it came from the same emails I was studying when I decided what to add, which is the reason for keeping a held-out set. The link text check fired on 2 of the 150 phishing emails across all three sets and on none of the 150 legitimate ones. It is right when it fires, but it is rare.

For completeness I also ran version 2 on the first test set afterwards. It gave 30 true positives, 20 false negatives, 1 false positive and 49 true negatives, which is 60.0% detection, 2.0% false positive rate, 96.8% precision and 79.0% accuracy. That is two more phishing emails than version 1 caught there. I had already looked at that set, so I do not count it as a clean test, and the fresh test2 set is the fair comparison.

The 0.0% false positive rate and 100.0% precision on test2 come from 50 legitimate emails, all from 2002 and 2003. That does not mean the tool never raises false alarms.

Detection is the weak spot in both versions. Just over half of the phishing is caught, and almost all of that is at the SUSPICIOUS level, not LIKELY PHISHING. Most of what the tool catches is flagged because of failed authentication or pressure words, not because of one clear technical red flag.

## Limitations

The legitimate emails come from the SpamAssassin corpus and were written in 2002 and 2003, while the phishing emails are recent. That makes the result somewhat optimistic. In the tuning set, none of the 50 legitimate emails had an Authentication-Results header or an HTML part, while all 50 phishing emails had both. Modern legitimate mail looks different. It has authentication headers, HTML, tracking links and marketing language, and I expect more false alarms on it. My lowered thresholds make that worse, since a normal newsletter can easily contain two of my words, like "verify" and "expires". The link text check could also fire on newsletters whose visible address differs from a click tracking domain.

The data is small too. With 50 and 50 per set the numbers are rough, and every percentage moves by 1 or 2 points for each email that changes sides. The phishing samples come from the first 1000 files the GitHub contents API returns for the phishing_pot email folder. That listing is cut off at 1000 entries and sorted by file name, so the sample is not a random draw from the whole collection, and it is not the newest emails either.

Many phishing emails get no findings at all. In the version 1 test run, 14 of the 22 missed phishing emails scored 0, and in the version 2 test2 run, 8 of the 22 did. Six of the ten no-finding emails I looked at in the tuning set were not in English. Several others hid behind legitimate hosting such as Google Cloud Run, googleapis and imgur, so a check based on domains has nothing to flag. Others were advertising style spam with no obvious technical red flag. The extra languages in version 2 helped on the tuning set but not on test2, so simple word lists are probably not the real answer.

A few smaller gaps. The domain comparison uses the last two labels instead of a real public suffix list. Links inside HTML attachments are not extracted. Nothing is looked up online, so an unknown hash or domain tells you nothing. Across all 300 real emails the raw IP, punycode, risky attachment and double extension checks never fired, so I tested those with emails I built by hand. Those messages were only for checking the code and are not part of the data or the results. The shortener, many subdomains, link text and header checks did fire on real phishing emails.

## What I would add next

The first thing is VirusTotal lookups for attachment hashes and link domains, which would make the SHA-256 values the tool already prints actually useful. After that, lookalike domain detection, for example paypa1.com or a swapped letter, using edit distance against a list of brands.

Since non-English phishing was a big share of the misses, I would also want proper language detection and word lists checked by native speakers. The evaluation needs modern legitimate emails as well, ideally from a real mailbox with the owner's consent, to fix the 2002 and 2003 bias, and more samples per set so one email does not move the percentages so much.
