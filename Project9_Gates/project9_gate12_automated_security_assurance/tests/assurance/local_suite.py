"""Subprocess-only full unit suite count. Never retain raw stdout/stderr."""
import unittest,sys,json,io,contextlib
from pathlib import Path
root=Path(__file__).resolve().parents[2]
def main():
    with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
        suite=unittest.defaultTestLoader.discover(str(root/"tests/unit"))
        planned=suite.countTestCases()
        result=unittest.TextTestRunner(stream=io.StringIO(),verbosity=0).run(suite)
    payload={"planned":planned,"ran":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),"skipped":len(result.skipped),"expected_failures":len(result.expectedFailures),"unexpected_successes":len(result.unexpectedSuccesses)}
    print("G12_SUMMARY "+json.dumps(payload))
    return 0 if result.wasSuccessful() else 1
if __name__=="__main__":sys.exit(main())
