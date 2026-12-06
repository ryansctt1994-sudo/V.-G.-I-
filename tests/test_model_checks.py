"""The bounded models must fail loudly on a broken invariant, with and without -O.

Each case plants a defect in a model, runs it in a fresh interpreter in both
normal and optimized (-O) mode, and requires a nonzero exit with ModelViolation.
Before the explicit checks, -O stripped the `assert`-based invariants and the
planted defects exited 0 while reporting success.
"""
import os, subprocess, sys, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = {'normal': [], 'optimized (-O)': ['-O']}

PLANTED = {
    'v0.2 model: approval without verification': '''
from dataclasses import replace
import gie.model as m
real = m.transitions
def planted(s):
    yield from real(s)
    if not s.approved:
        yield 'planted_approval_without_evidence', replace(s, approved=True, valid_evidence=False)
m.transitions = planted
m.explore()
''',
    'v0.3 model: duplicate release': '''
from dataclasses import replace
import gie.model_transparency as m
real = m.transitions
def planted(s):
    yield from real(s)
    if s.releases == 1:
        yield 'planted_second_release', replace(s, releases=2)
m.transitions = planted
m.explore()
''',
    'v0.4 model: violation in the honest-monitor run': '''
import gie.model_v04 as m
real = m.explore
def planted(allow_both=False):
    result = real(allow_both)
    return result if allow_both else dict(result, violations=1)
m.explore = planted
m.main()
''',
    'v0.4 model: expected counterexample missing': '''
import gie.model_v04 as m
real = m.explore
def planted(allow_both=False):
    result = real(allow_both)
    return dict(result, double_release_states=0) if allow_both else result
m.explore = planted
m.main()
''',
}

CLEAN = {
    'v0.2 model': 'import gie.model as m; m.explore()',
    'v0.3 model': 'import gie.model_transparency as m; m.explore()',
    'v0.4 model': 'import gie.model_v04 as m; m.main()',
}


def run(flags, code):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    return subprocess.run([sys.executable, *flags, '-c', code], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


class ModelCheckTests(unittest.TestCase):
    def test_planted_violation_fails_in_every_mode(self):
        for name, code in PLANTED.items():
            for mode, flags in MODES.items():
                with self.subTest(case=name, mode=mode):
                    r = run(flags, code)
                    self.assertNotEqual(r.returncode, 0, f'{name} passed under {mode}:\n{r.stdout}{r.stderr}')
                    self.assertIn('ModelViolation', r.stderr)

    def test_unmodified_models_pass_in_every_mode(self):
        for name, code in CLEAN.items():
            for mode, flags in MODES.items():
                with self.subTest(case=name, mode=mode):
                    r = run(flags, code)
                    self.assertEqual(r.returncode, 0, f'{name} failed under {mode}:\n{r.stdout}{r.stderr}')

    def test_optimized_mode_is_really_optimized(self):
        # Guards the test itself: -O must actually strip asserts in the child.
        self.assertEqual(run(['-O'], 'assert False').returncode, 0)
        self.assertNotEqual(run([], 'assert False').returncode, 0)


if __name__ == '__main__':
    unittest.main()
