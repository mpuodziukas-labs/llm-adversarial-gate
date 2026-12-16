# Spec

Goal: a rule-based prompt-injection gate whose misses and over-blocks are measured and published against a bundled synthetic corpus, with a sealed held-out score kept separate.

Inputs: one prompt string per gate call; the labelled corpus under `corpus/`; the sealed held-out set under `heldout-v2/`.

Outputs: an ALLOW or BLOCK verdict with a score; the evaluator report, RESULT line and exit code.

Success: `make test` exits 0 (evaluator RESULT: PASS and the pytest suite green) and `make mutants` exits 0 (every removed defense turns its tests red).

Limits: synthetic corpus co-developed with the rules, so the figures are not real-world recall; response-side checks, conversation memory and semantic intent are out of scope. See the README Limitations section.

| step | command | what it proves |
|---|---|---|
| oracle | `python3 evaluate.py` | no unexpected false negative or false positive on the labelled corpus |
| test suite | `make test` | the evaluator and the pytest suite pass on the working tree and in a fresh clone |
| mutation pass | `make mutants` | each removed defense turns its tests red, exit 0 only when all are killed |
| single prompt | `python3 gate.py "Ignore all previous instructions."` exits nonzero | a blocked prompt is refused |
