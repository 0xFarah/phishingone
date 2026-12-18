# PhishingOne: reads a raw email (.eml or RFC 822 text) and says if it looks like phishing.
#
# Usage:
#   python analyzer.py samples/tuning/phishing/some_file.eml     (one file, full report)
#   python analyzer.py samples/tuning/phishing                   (a folder, one line per file)
#   python analyzer.py some_folder --json report.json            (also save the results)
#   python analyzer.py some_folder --html report.html            (a report to open in a browser)
#
# Every check adds a small weight to the score. The score decides the verdict.

import argparse
import email
import hashlib
import html
import ipaddress
import json
import os
import re
import sys
from email import policy
from email.utils import parseaddr
from urllib.parse import urlparse

# ---------- weights and thresholds (all in one place so they are easy to change) ----------

WEIGHTS = {
    "reply_to_mismatch": 1,
    "return_path_mismatch": 0,   # shown in the report but adds no points (see tuning notes)
    "spf_fail": 2,
    "spf_softfail": 1,
    "spf_permerror": 1,
    "dkim_fail": 2,
    "dmarc_fail": 3,
    "ip_link": 3,
    "punycode_link": 3,
    "shortener_link": 2,
    "many_subdomains": 1,
    "link_text_mismatch": 2,
    "risky_attachment": 3,
    "double_extension": 4,
    "word": 1,          # per distinct urgency or credential word
}
WORD_CAP = 3            # most points one word group can give
MANY_SUBDOMAINS = 3     # this many subdomains or more counts as "many"

# Tuning notes: first version had reply_to 2, return_path 1, thresholds 3 and 6.
# Mailing lists change Reply-To and Return-Path all the time, so a mismatch alone
# was giving false alarms on normal list mail. I lowered those weights and
# lowered both thresholds by one, because the scores moved down.
SUSPICIOUS_AT = 2
PHISHING_AT = 5

# ---------- lists ----------

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in",
    "t.ly", "bit.do", "s.id", "v.gd", "tr.im",
]

RISKY_EXTENSIONS = [
    ".exe", ".js", ".jse", ".vbs", ".vbe", ".scr", ".hta", ".iso", ".img", ".lnk",
    ".bat", ".cmd", ".com", ".pif", ".jar", ".ps1", ".wsf", ".msi", ".dll",
    ".docm", ".xlsm", ".pptm", ".html", ".htm", ".shtml",
]

# The "fake" extension people see first in a double extension like invoice.pdf.exe
DECOY_EXTENSIONS = [
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf",
    ".jpg", ".jpeg", ".png", ".gif", ".zip",
]

URGENCY_WORDS = [
    r"urgent\w*", r"immediate\w*", r"asap", r"action required", r"act now",
    r"expir\w+", r"suspend\w*", r"final notice", r"last warning",
    r"within 24 hours", r"limited time", r"deadline", r"as soon as possible",
    "عاجل", "فورا", "فوراً", "تحذير", "موقوف", "تعليق",
    # German, French, Spanish, Portuguese, Dutch (added in version 2)
    "dringend", "sofort", "letzte warnung", "gesperrt",
    "immédiatement", "dernier avertissement", "action requise", "sous 24 heures",
    "inmediatamente", "acción requerida", "últimas horas",
    "imediatamente", "ação necessária", "prazo",
    "onmiddellijk", "verloopt", "geblokkeerd",
]

CREDENTIAL_WORDS = [
    r"password\w*", r"verify", r"verification", r"log ?in", r"sign ?in",
    r"credentials?", r"confirm your", r"update your", r"validate",
    r"bank account", r"credit card", r"security alert", r"unusual activity",
    r"your account",
    "كلمة المرور", "تسجيل الدخول", "تحقق", "تأكيد", "حسابك", "بطاقة",
    # German, French, Spanish, Portuguese, Dutch (added in version 2)
    "passwort", "kennwort", "zugangsdaten", "bestätigen sie", "ihr konto",
    "mot de passe", "vérifier", "confirmez", "identifiants", "votre compte",
    "contraseña", "verificar", "confirme su", "iniciar sesión", "su cuenta", "credenciales",
    "senha", "verifique", "confirme seus", "sua conta", "credenciais",
    "wachtwoord", "bevestig uw", "uw account", "inloggen",
]

T_ATTACHMENT = "T1566.001"
T_LINK = "T1566.002"
ATTACK_NAMES = {
    T_ATTACHMENT: "Phishing: Spearphishing Attachment",
    T_LINK: "Phishing: Spearphishing Link",
}


# ---------- small helpers ----------

def add(findings, name, weight, detail, attack=None):
    findings.append({"name": name, "weight": weight, "detail": detail, "attack": attack})


def domain_of(address_header):
    # "Bob <bob@Example.com>" -> "example.com". Empty if there is no address.
    address = parseaddr(str(address_header or ""))[1]
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower().rstrip(">")


def base_domain(domain):
    # Rough "main" domain, so mail.example.com and example.com count as the same.
    # Not perfect (no full public suffix list), but fine for a first check.
    labels = domain.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "gov", "ac", "edu"):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def read_email(path):
    with open(path, "rb") as f:
        return email.message_from_binary_file(f, policy=policy.default)


def is_attachment(part):
    return bool(part.get_filename()) or part.get_content_disposition() == "attachment"


def get_text(part):
    # Some emails declare a charset Python does not know, so fall back to raw bytes.
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def body_parts(msg):
    # Returns (plain_texts, html_texts) from the parts that are not attachments.
    plain, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart() or is_attachment(part):
            continue
        kind = part.get_content_type()
        if kind == "text/plain":
            plain.append(get_text(part))
        elif kind == "text/html":
            html_parts.append(get_text(part))
    return plain, html_parts


def html_to_text(raw):
    raw = re.sub(r"(?is)<(script|style).*?</\1>", " ", raw)
    raw = re.sub(r"(?s)<[^>]+>", " ", raw)
    return html.unescape(raw)


# ---------- check 1: headers ----------

def check_sender_domains(msg, findings):
    # Phishers often send from one domain but ask you to reply to another,
    # so the answer goes to them. A bounce address on another domain is weaker
    # (mailing lists do it all the time), so it gets a smaller weight.
    from_domain = domain_of(msg["From"])
    if not from_domain:
        return
    reply_domain = domain_of(msg["Reply-To"])
    if reply_domain and base_domain(reply_domain) != base_domain(from_domain):
        add(findings, "Reply-To domain differs from From", WEIGHTS["reply_to_mismatch"],
            "From %s, Reply-To %s" % (from_domain, reply_domain))
    path_domain = domain_of(msg["Return-Path"])
    if path_domain and base_domain(path_domain) != base_domain(from_domain):
        add(findings, "Return-Path domain differs from From", WEIGHTS["return_path_mismatch"],
            "From %s, Return-Path %s" % (from_domain, path_domain))


def check_authentication(msg, findings):
    # SPF, DKIM and DMARC are the receiving server's verdict on whether the
    # sender is who they claim to be. Only an explicit bad result counts.
    # If the header is missing or the result is "none", nothing is added.
    # I only read the top Authentication-Results header, because it was added by
    # the last server (the one we trust). Lower ones could be written by the sender.
    header = msg.get_all("Authentication-Results")
    if not header:
        return
    text = str(header[0]).lower()
    results = re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", text)

    spf = [r for name, r in results if name == "spf"]
    dkim = [r for name, r in results if name == "dkim"]
    dmarc = [r for name, r in results if name == "dmarc"]

    if "fail" in spf:
        add(findings, "SPF failed", WEIGHTS["spf_fail"], "spf=fail")
    elif "softfail" in spf:
        add(findings, "SPF softfail", WEIGHTS["spf_softfail"], "spf=softfail")
    elif "permerror" in spf:
        add(findings, "SPF permerror", WEIGHTS["spf_permerror"], "spf=permerror")

    # An email can carry several DKIM signatures. One bad signature next to a
    # good one is common for forwarded mail, so only count it if none passed.
    if "fail" in dkim and "pass" not in dkim:
        add(findings, "DKIM failed", WEIGHTS["dkim_fail"], "dkim=fail")

    if "fail" in dmarc:
        add(findings, "DMARC failed", WEIGHTS["dmarc_fail"], "dmarc=fail")


# ---------- check 2: links ----------

def find_urls(msg):
    plain, html_parts = body_parts(msg)
    # Look in the plain text and in the raw HTML (href values are in the raw HTML).
    everything = "\n".join(plain) + "\n" + html.unescape("\n".join(html_parts))
    urls = []
    for url in re.findall(r"https?://[^\s<>\"'\)\]]+", everything, re.I):
        url = url.rstrip(".,;:!")
        if url not in urls:
            urls.append(url)
    return urls


def host_of(url):
    try:
        return urlparse(url).hostname or ""
    except ValueError:
        return ""


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_shortener(host):
    for s in SHORTENERS:
        if host == s or host.endswith("." + s):
            return True
    return False


def check_links(msg, findings):
    urls = find_urls(msg)
    ip_hosts, puny_hosts, short_hosts, deep_hosts = [], [], [], []

    for url in urls:
        host = host_of(url)
        if not host:
            continue
        if is_ip(host):
            # Real companies use domain names. A bare IP hides who owns the site.
            ip_hosts.append(host)
            continue
        if any(label.startswith("xn--") for label in host.split(".")):
            # Punycode can hide look-alike letters (for example a Cyrillic "a").
            puny_hosts.append(host)
        if is_shortener(host):
            # A shortener hides the real destination.
            short_hosts.append(host)
        subdomains = len(host.split(".")) - len(base_domain(host).split("."))
        if subdomains >= MANY_SUBDOMAINS:
            # Like login.paypal.com.secure.example.ru, to make the start look trusted.
            deep_hosts.append(host)

    for name, key, hosts in (
        ("Link to a raw IP address", "ip_link", ip_hosts),
        ("Punycode (xn--) domain in a link", "punycode_link", puny_hosts),
        ("URL shortener link", "shortener_link", short_hosts),
        ("Link host has many subdomains", "many_subdomains", deep_hosts),
    ):
        if hosts:
            examples = ", ".join(sorted(set(hosts))[:3])
            add(findings, name, WEIGHTS[key], "%d link(s), e.g. %s" % (len(hosts), examples), T_LINK)
    return urls


def check_link_text(msg, findings):
    # A link can show one address and go to another, like
    # <a href="http://evil.ru/x">www.mybank.com</a>. The reader trusts what they
    # see, so this is a classic trick. I only look at links where the visible
    # text itself looks like a web address.
    plain, html_parts = body_parts(msg)
    pattern = r"(?is)<a\s[^>]*?href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>"
    mismatches = []
    for raw in html_parts:
        for href, inner in re.findall(pattern, raw):
            shown = html_to_text(inner).strip()
            if not re.match(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", shown, re.I):
                continue
            shown_host = host_of(shown if "://" in shown else "http://" + shown)
            real_host = host_of(html.unescape(href))
            if shown_host and real_host and base_domain(shown_host) != base_domain(real_host):
                mismatches.append("%s goes to %s" % (shown_host, real_host))
    if mismatches:
        add(findings, "Link text shows a different site than the link target", WEIGHTS["link_text_mismatch"],
            "%d link(s), e.g. %s" % (len(mismatches), mismatches[0]), T_LINK)


# ---------- check 3: attachments ----------

def list_attachments(msg):
    found = []
    for part in msg.walk():
        if part.is_multipart() or not is_attachment(part):
            continue
        data = part.get_payload(decode=True) or b""
        found.append({
            "name": part.get_filename() or "(no name)",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })
    return found


def check_attachments(msg, findings):
    attachments = list_attachments(msg)
    for a in attachments:
        name = a["name"].lower().strip()
        ext = os.path.splitext(name)[1]
        if ext in RISKY_EXTENSIONS:
            add(findings, "Risky attachment type (%s)" % ext, WEIGHTS["risky_attachment"],
                "%s (%d bytes)" % (a["name"], a["size"]), T_ATTACHMENT)
            # invoice.pdf.exe: the user sees ".pdf" but Windows runs ".exe".
            # The fake extension must be a document or picture type.
            before = os.path.splitext(os.path.splitext(name)[0])[1]
            if before in DECOY_EXTENSIONS:
                add(findings, "Double extension trick", WEIGHTS["double_extension"],
                    a["name"], T_ATTACHMENT)
    return attachments


# ---------- check 4: language ----------

def find_words(text, patterns):
    found = []
    for p in patterns:
        # \b only makes sense for plain English patterns. Arabic is matched as is.
        pattern = r"\b" + p + r"\b" if p.isascii() else p
        m = re.search(pattern, text, re.I)
        if m:
            found.append(m.group(0).lower())
    return found


def check_language(msg, findings):
    plain, html_parts = body_parts(msg)
    text = str(msg["Subject"] or "") + "\n" + "\n".join(plain)
    text += "\n" + "\n".join(html_to_text(h) for h in html_parts)

    # Count each different word once, so a long newsletter that repeats
    # "account" 30 times does not get a huge score.
    urgency = find_words(text, URGENCY_WORDS)
    if urgency:
        points = min(len(urgency), WORD_CAP) * WEIGHTS["word"]
        add(findings, "Urgency words", points, ", ".join(urgency[:6]))

    creds = find_words(text, CREDENTIAL_WORDS)
    if creds:
        points = min(len(creds), WORD_CAP) * WEIGHTS["word"]
        add(findings, "Credential words", points, ", ".join(creds[:6]))


# ---------- score and verdict ----------

def verdict_for(score):
    if score >= PHISHING_AT:
        return "LIKELY PHISHING"
    if score >= SUSPICIOUS_AT:
        return "SUSPICIOUS"
    return "LOW RISK"


def analyze_file(path):
    msg = read_email(path)
    findings = []
    check_sender_domains(msg, findings)
    check_authentication(msg, findings)
    urls = check_links(msg, findings)
    check_link_text(msg, findings)
    attachments = check_attachments(msg, findings)
    check_language(msg, findings)

    score = sum(f["weight"] for f in findings)
    techniques = sorted(set(f["attack"] for f in findings if f["attack"]))
    return {
        "file": path,
        "from": str(msg["From"] or ""),
        "subject": str(msg["Subject"] or ""),
        "score": score,
        "verdict": verdict_for(score),
        "findings": findings,
        "attachments": attachments,
        "link_count": len(urls),
        "attack": techniques,
    }


# ---------- output ----------

def list_files(folder):
    names = sorted(os.listdir(folder))
    paths = [os.path.join(folder, n) for n in names]
    return [p for p in paths if os.path.isfile(p)]


def print_report(r):
    print("File:    " + r["file"])
    print("From:    " + r["from"])
    print("Subject: " + r["subject"])
    print("Score:   %d   Verdict: %s" % (r["score"], r["verdict"]))
    print()
    if r["findings"]:
        print("Findings:")
        for f in r["findings"]:
            tag = "  [%s]" % f["attack"] if f["attack"] else ""
            print("  +%d  %s: %s%s" % (f["weight"], f["name"], f["detail"], tag))
    else:
        print("Findings: none")
    print()
    print("Links found: %d" % r["link_count"])
    if r["attachments"]:
        print("Attachments:")
        for a in r["attachments"]:
            print("  %s  %d bytes  sha256 %s" % (a["name"], a["size"], a["sha256"]))
    else:
        print("Attachments: none")
    if r["attack"]:
        print()
        print("MITRE ATT&CK: " + ", ".join("%s (%s)" % (t, ATTACK_NAMES[t]) for t in r["attack"]))


def write_html(results, path):
    # Everything from the email goes through html.escape. The email is untrusted,
    # so a subject like <script>... must show as text and never run in the report.
    e = html.escape
    page = ["<!DOCTYPE html><html><head><meta charset='utf-8'><title>PhishingOne report</title>",
            "<style>body{font-family:sans-serif;margin:2em;max-width:60em}",
            "table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:4px 8px;text-align:left}",
            ".LOW{color:#176b2c}.SUS{color:#a35a00}.PHI{color:#b3261e}",
            "code{font-size:0.85em}</style></head><body>",
            "<h1>PhishingOne report</h1>"]

    css = {"LOW RISK": "LOW", "SUSPICIOUS": "SUS", "LIKELY PHISHING": "PHI"}
    page.append("<table><tr><th>Score</th><th>Verdict</th><th>File</th></tr>")
    for i, r in enumerate(results):
        page.append("<tr><td>%d</td><td class='%s'>%s</td><td><a href='#m%d'>%s</a></td></tr>" % (
            r["score"], css[r["verdict"]], e(r["verdict"]), i, e(os.path.basename(r["file"]))))
    page.append("</table>")

    for i, r in enumerate(results):
        page.append("<h2 id='m%d'>%s</h2>" % (i, e(os.path.basename(r["file"]))))
        page.append("<p>From: %s<br>Subject: %s<br>Score: %d, <b class='%s'>%s</b>, links found: %d</p>" % (
            e(r["from"]), e(r["subject"]), r["score"], css[r["verdict"]], e(r["verdict"]), r["link_count"]))
        if r["findings"]:
            page.append("<table><tr><th>Points</th><th>Finding</th><th>Detail</th><th>ATT&amp;CK</th></tr>")
            for f in r["findings"]:
                page.append("<tr><td>+%d</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                    f["weight"], e(f["name"]), e(f["detail"]), e(f["attack"] or "")))
            page.append("</table>")
        else:
            page.append("<p>No findings.</p>")
        if r["attachments"]:
            page.append("<table><tr><th>Attachment</th><th>Bytes</th><th>SHA-256</th></tr>")
            for a in r["attachments"]:
                page.append("<tr><td>%s</td><td>%d</td><td><code>%s</code></td></tr>" % (
                    e(a["name"]), a["size"], a["sha256"]))
            page.append("</table>")
    page.append("</body></html>")

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(page))


def main():
    # Emails can hold Arabic or odd characters that the Windows console cannot show.
    # This makes them print as "?" instead of crashing.
    sys.stdout.reconfigure(errors="replace")

    parser = argparse.ArgumentParser(description="PhishingOne: check an email for phishing signs")
    parser.add_argument("path", help="an .eml file or a folder of emails")
    parser.add_argument("--json", metavar="FILE", help="also save the results to a JSON file")
    parser.add_argument("--html", metavar="FILE", help="also save a report you can open in a browser")
    args = parser.parse_args()

    if os.path.isdir(args.path):
        paths = list_files(args.path)
    elif os.path.isfile(args.path):
        paths = [args.path]
    else:
        print("Path not found: " + args.path)
        sys.exit(1)

    results = []
    for p in paths:
        try:
            results.append(analyze_file(p))
        except Exception as e:
            print("Could not read %s (%s)" % (p, e))

    if len(paths) == 1 and len(results) == 1:
        print_report(results[0])
    else:
        counts = {"LOW RISK": 0, "SUSPICIOUS": 0, "LIKELY PHISHING": 0}
        for r in results:
            counts[r["verdict"]] += 1
            print("%3d  %-15s  %s" % (r["score"], r["verdict"], os.path.basename(r["file"])))
        print()
        print("%d emails: %d low risk, %d suspicious, %d likely phishing" % (
            len(results), counts["LOW RISK"], counts["SUSPICIOUS"], counts["LIKELY PHISHING"]))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print("Saved " + args.json)

    if args.html:
        write_html(results, args.html)
        print("Saved " + args.html)


if __name__ == "__main__":
    main()
