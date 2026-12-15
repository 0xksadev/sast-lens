.PHONY: test compile rules scan self-scan poc clean

test:
	python3 -m unittest discover -s tests -t . -v

compile:
	python3 -m compileall -q sast_lens tests

rules:
	python3 -m sast_lens rules

scan:
	python3 -m sast_lens scan tests/fixtures/vulnerable --fail-on none

self-scan:
	python3 -m sast_lens scan . --config examples/sast-lens.toml --fail-on high

poc:
	bash scripts/poc.sh

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf reports sast-lens.sarif
