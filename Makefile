PY ?= python
TARGET_PORT ?= 8000

.PHONY: install test lint target data demo demo-live bench bench-perf soak clean

install:
	$(PY) -m pip install -r requirements.txt

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check .

target:
	$(PY) -m uvicorn target.app:app --host 127.0.0.1 --port $(TARGET_PORT)

data:
	$(PY) -m target.gen_data

# The whole loop, offline, against our own synthetic target (about a minute or two).
demo:
	$(PY) -m demo.run_demo

# Same, but keeps the control room up afterwards (Ctrl-C to stop). MANUAL=1: decide in the UI.
# PACE=1: scripted operator waits 1s per approval (good for a screen recording, about 2 minutes).
demo-live:
	$(PY) -m demo.run_demo --keep-alive $(if $(MANUAL),--manual,) $(if $(PACE),--pace $(PACE),)

# Re-score the last run against the ground truth and rewrite docs/BENCHMARKS.md.
bench:
	$(PY) -m bench.score

# Speed: run the demo RUNS times, print median/p95/min/max of every metric (out-perf/perf.json).
# COMPARE=bench/baseline.json adds a before/after table. LOCK=<file> holds that lock around each run.
RUNS ?= 3
bench-perf:
	$(PY) -m bench.perf --runs $(RUNS) $(if $(COMPARE),--compare $(COMPARE),) $(if $(LOCK),--lock $(LOCK),)

# 20 deploy cycles in one process: RSS, gateway overhead and the audit chain (several minutes).
soak:
	$(PY) -m pytest -m slow -s tests/test_soak.py

clean:
	rm -rf out out-perf .pytest_cache .ruff_cache
