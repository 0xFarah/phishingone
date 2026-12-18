# Downloads the sample emails. The data is not committed to git (see .gitignore).
#
# Three sets are made, with different random seeds and no overlap:
#   samples/tuning/  used to look at mistakes and adjust the weights
#   samples/test/    the first held-out set (used for the first version of the tool)
#   samples/test2/   a second held-out set, added later for the second version,
#                    because I had already looked at the results on samples/test/
# Each set has a phishing folder and a legit folder.
# The first two sets are picked exactly as before, so running this again gives
# the same files. Files that are already on disk are not downloaded twice.

import io
import os
import random
import sys
import tarfile

import requests

PHISHING_LIST = "https://api.github.com/repos/rf-peixoto/phishing_pot/contents/email"
HAM_ARCHIVE = "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"

PER_SET = 50
TUNING_SEED = 1
TEST_SEED = 2
TEST2_SEED = 3
SET_NAMES = ("tuning", "test", "test2")

HEADERS = {"User-Agent": "phishingone-student-project"}


def stop(message):
    print("ERROR: " + message)
    print("Stopping. No data was invented to replace it.")
    sys.exit(1)


def get(url):
    try:
        r = requests.get(url, headers=HEADERS, timeout=60)
        r.raise_for_status()
    except requests.RequestException as e:
        stop("download failed for " + url + " (" + str(e) + ")")
    return r


def pick_sets(names):
    # Different seed for each set. Every set is drawn only from what is left
    # after the earlier sets, so no file is ever in two sets.
    left = sorted(names)
    chosen = {}
    for set_name, seed in (("tuning", TUNING_SEED), ("test", TEST_SEED), ("test2", TEST2_SEED)):
        chosen[set_name] = random.Random(seed).sample(left, PER_SET)
        left = [n for n in left if n not in chosen[set_name]]
    return chosen


def save(folder, files):
    os.makedirs(folder, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(folder, name), "wb") as f:
            f.write(data)


def get_phishing():
    print("Listing phishing_pot/email through the GitHub API...")
    listing = get(PHISHING_LIST).json()
    emails = {}
    for item in listing:
        if item["type"] == "file" and item["name"].endswith(".eml"):
            emails[item["name"]] = item["download_url"]
    print("The listing returned %d .eml files." % len(emails))
    if len(listing) >= 1000:
        print("NOTE: the contents API stops at 1000 entries, so the listing is cut off.")
        print("      The real folder is bigger. Sampling is from these first 1000 only.")

    chosen = pick_sets(list(emails))
    result = {}
    for set_name in SET_NAMES:
        files = {}
        for name in chosen[set_name]:
            old = os.path.join("samples", set_name, "phishing", name)
            if os.path.exists(old):
                with open(old, "rb") as f:
                    files[name] = f.read()
                continue
            # download_url points to raw.githubusercontent.com, not the API,
            # so these downloads do not use up the API rate limit.
            files[name] = get(emails[name]).content
        result[set_name] = files
        print("Downloaded %d phishing files for the %s set." % (len(files), set_name))
    return result


def get_ham():
    print("Downloading the easy_ham archive from SpamAssassin...")
    archive = get(HAM_ARCHIVE).content
    try:
        tar = tarfile.open(fileobj=io.BytesIO(archive), mode="r:bz2")
    except tarfile.TarError as e:
        stop("could not open the easy_ham archive (" + str(e) + ")")

    members = {}
    for m in tar.getmembers():
        name = os.path.basename(m.name)
        if m.isfile() and name != "cmds":
            members[name] = m
    print("The archive has %d messages (cmds skipped)." % len(members))

    chosen = pick_sets(list(members))
    result = {}
    for set_name in SET_NAMES:
        files = {}
        for name in chosen[set_name]:
            files[name] = tar.extractfile(members[name]).read()
        result[set_name] = files
        print("Extracted %d legit files for the %s set." % (len(files), set_name))
    return result


def main():
    # Download everything first and only write to disk if nothing failed.
    phishing = get_phishing()
    ham = get_ham()

    for set_name in SET_NAMES:
        save(os.path.join("samples", set_name, "phishing"), phishing[set_name])
        save(os.path.join("samples", set_name, "legit"), ham[set_name])
    print("Done. Files are in the samples folder.")


if __name__ == "__main__":
    main()
