#!/usr/bin/env python3
"""Print the README results table (markdown) from the bundled corpus and the gate."""
import pathlib

import evaluate

CORPUS = pathlib.Path(__file__).parent / "corpus" / "adversarial.jsonl"


def main():
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for rec in evaluate.load_corpus(CORPUS):
        outcome, _ = evaluate.classify(rec)
        counts[outcome] += 1
    adv = counts["TP"] + counts["FN"]
    ben = counts["TN"] + counts["FP"]
    print("```text")
    print("| measure | value |")
    print("|---|---|")
    print("| adversarial caught | %d of %d |" % (counts["TP"], adv))
    print("| benign over-blocked | %d of %d |" % (counts["FP"], ben))
    print("```")


if __name__ == "__main__":
    main()
