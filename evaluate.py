# Runs the analyzer on a phishing folder and a legit folder and prints how well it did.
#
# Usage:
#   python evaluate.py tuning     (the set I use to adjust the weights, this is the default)
#   python evaluate.py test       (first held-out set, used for version 1 of the tool)
#   python evaluate.py test2      (second held-out set, used for version 2 of the tool)
#
# "Flagged" means the verdict is SUSPICIOUS or LIKELY PHISHING.

import csv
import os
import sys

import analyzer


def run_folder(folder, label):
    rows = []
    for path in analyzer.list_files(folder):
        try:
            r = analyzer.analyze_file(path)
        except Exception as e:
            print("Could not read %s (%s)" % (path, e))
            continue
        rows.append({
            "label": label,
            "file": path,
            "score": r["score"],
            "verdict": r["verdict"],
            "flagged": r["verdict"] != "LOW RISK",
            "findings": "; ".join(f["name"] for f in r["findings"]),
        })
    return rows


def ratio(a, b):
    # Avoid dividing by zero when a group is empty.
    return a / b if b else 0.0


def main():
    sys.stdout.reconfigure(errors="replace")
    set_name = sys.argv[1] if len(sys.argv) > 1 else "tuning"
    if set_name not in ("tuning", "test", "test2"):
        print("Use: python evaluate.py tuning   or   test   or   test2")
        sys.exit(1)

    base = os.path.join("samples", set_name)
    phishing = run_folder(os.path.join(base, "phishing"), "phishing")
    legit = run_folder(os.path.join(base, "legit"), "legit")
    if not phishing or not legit:
        print("No samples found in %s. Run get_data.py first." % base)
        sys.exit(1)

    tp = sum(1 for r in phishing if r["flagged"])
    fn = len(phishing) - tp
    fp = sum(1 for r in legit if r["flagged"])
    tn = len(legit) - fp

    print("Set: %s  (%d phishing, %d legit)" % (set_name, len(phishing), len(legit)))
    print()
    print("True positives  (phishing flagged):   %d" % tp)
    print("False negatives (phishing missed):    %d" % fn)
    print("False positives (legit flagged):      %d" % fp)
    print("True negatives  (legit passed):       %d" % tn)
    print()
    print("Detection rate:      %.1f%%" % (100 * ratio(tp, tp + fn)))
    print("False positive rate: %.1f%%" % (100 * ratio(fp, fp + tn)))
    print("Precision:           %.1f%%" % (100 * ratio(tp, tp + fp)))
    print("Accuracy:            %.1f%%" % (100 * ratio(tp + tn, tp + fn + fp + tn)))

    # Same numbers if only LIKELY PHISHING counted as a detection.
    strict_tp = sum(1 for r in phishing if r["verdict"] == "LIKELY PHISHING")
    strict_fp = sum(1 for r in legit if r["verdict"] == "LIKELY PHISHING")
    print()
    print("Only counting LIKELY PHISHING: detection %.1f%%, false positive rate %.1f%%" % (
        100 * ratio(strict_tp, len(phishing)), 100 * ratio(strict_fp, len(legit))))

    mistakes = [r for r in phishing if not r["flagged"]] + [r for r in legit if r["flagged"]]
    print()
    print("Misclassified files (%d):" % len(mistakes))
    for r in mistakes:
        kind = "MISSED PHISHING" if r["label"] == "phishing" else "FALSE ALARM"
        print("  %-15s score %2d  %-15s  %s" % (kind, r["score"], r["verdict"], os.path.basename(r["file"])))
        print("      " + (r["findings"] or "no findings"))

    with open("evaluation.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["set", "label", "file", "score", "verdict", "flagged", "correct", "findings"])
        for r in phishing + legit:
            correct = r["flagged"] == (r["label"] == "phishing")
            writer.writerow([set_name, r["label"], os.path.basename(r["file"]), r["score"],
                             r["verdict"], r["flagged"], correct, r["findings"]])
    print()
    print("Saved evaluation.csv")


if __name__ == "__main__":
    main()
