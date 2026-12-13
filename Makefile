PYTHON ?= python3

.PHONY: test mutants

# the oracle, then the pytest suite
test:
	$(PYTHON) evaluate.py
	$(PYTHON) -m pytest -q tests

# removes each defense in a scratch copy; exit 0 only if every mutant turns its tests red
mutants:
	$(PYTHON) mutants.py
