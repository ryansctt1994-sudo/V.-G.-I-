.PHONY: demo test test-leaks test-mutants install

install:
	pip install -e .

demo:
	python -m apps.cli.demo

test:
	python -m unittest discover -s tests -v

# Fails if any SQLite connection is leaked. `-W error::ResourceWarning` is NOT a
# gate: the warning is raised in a finalizer, where Python prints and ignores it,
# so the run still exits 0. Leaked-connection warnings need Python 3.13+.
test-leaks:
	@python -c 'import sys; sys.exit(sys.version_info < (3, 13) and "test-leaks needs Python 3.13+")'
	@out=$$(python -W always::ResourceWarning -m unittest discover -s tests 2>&1); rc=$$?; \
	echo "$$out" | tail -3; \
	if echo "$$out" | grep -q "ResourceWarning"; then \
	  echo "$$out" | grep "ResourceWarning: unclosed"; echo "FAIL: leaked resources"; exit 1; fi; exit $$rc

# Removes each guard in turn, in temporary copies, and requires a test to fail.
test-mutants:
	python tests/mutants.py
