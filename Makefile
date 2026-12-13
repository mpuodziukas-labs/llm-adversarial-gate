PYTHON ?= python3

.PHONY: test mutants fuzz regen check

# RESULTS_CMD prints the README results table from the corpus and the gate
RESULTS_CMD ?= $(PYTHON) report.py

# the oracle, then the pytest suite
test:
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q tests

# full 200-variant fuzz over every corpus attack (slow)
fuzz:
	FUZZ_CORPUS=1 $(PYTHON) -m pytest -q tests/test_fuzz_20261213.py

# removes each defense in a scratch copy; exit 0 only if every mutant turns its tests red
mutants:
	$(PYTHON) mutants.py

# rewrite the README results table from the repo's own code and data
regen:
	$(PYTHON) tools/regen_table.py --cmd "$(RESULTS_CMD)"

# exit 1 if the README results table differs from what report.py prints
check:
	$(PYTHON) tools/regen_table.py --check --cmd "$(RESULTS_CMD)"
