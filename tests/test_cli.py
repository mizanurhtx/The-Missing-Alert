import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from missing_alert.__main__ import main
from missing_alert.observations import join
from missing_alert.schema import read_suite
from missing_alert.twin import scenario


class CommandTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.suite = self.folder / "cases.json"

    def invoke(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return main(list(map(str, args)))

    def test_return_codes_and_outputs(self):
        self.assertEqual(self.invoke("check", "--out", self.folder), 0)
        for name in ("report.md", "report.json", "junit.xml"):
            self.assertTrue((self.folder / name).stat().st_size > 0)
        self.assertEqual(self.invoke("check", "--profile", "drift"), 1)
        self.assertEqual(self.invoke("check", "--suite", self.suite), 2)

    def test_standalone_export_and_replay(self):
        self.assertEqual(self.invoke("sample", "drift", "--output", self.suite), 0)
        self.assertEqual(self.invoke("sample", "--output", self.suite), 2)
        self.assertEqual(self.invoke("check", "--suite", self.suite), 1)
        self.assertEqual(self.invoke("check", "--suite", self.suite, "--repair"), 0)

    def test_windows_roundtrip_with_observations(self):
        self.assertEqual(self.invoke("convert", "examples/windows.csv", "--rule", "failed_logons",
                                     "--count", 11, "--expect", "alert", "--output", self.suite), 0)
        self.assertEqual(self.invoke("check", "--suite", self.suite,
                                     "--observations", "examples/observations.csv"), 0)
        obs = self.folder / "obs.csv"
        obs.write_text("case_id,rule,observed\nWIN-01,failed_logons,quiet\n")
        self.assertEqual(self.invoke("check", "--suite", self.suite,
                                     "--observations", obs, "--out", self.folder), 1)
        result = json.loads((self.folder/"report.json").read_text())
        self.assertEqual(result["results"][0]["verdict"], "siem")

    def test_no_inferred_or_ambiguous_siembackend_results(self):
        suite = scenario("baseline")
        obs = self.folder / "observations.csv"
        item = "AUTH-01,failed_logons,alert\n"
        for row in ("", item, item*2, "AUTH-01,other,alert\n",
                    "AUTH-01,failed_logons,maybe\n", "bad\n"):
            obs.write_text("case_id,rule,observed\n"+row)
            with self.assertRaises(ValueError):
                join(suite, obs)
        with self.assertRaises(ValueError):
            join(read_suite(Path("examples/verified.json")), obs)

    def test_records_do_not_cross_cases(self):
        cases = scenario("baseline").cases
        first = cases[0]
        first.events = first.events[:6]
        first.expected_events = 6
        second = first.model_copy(deep=True)
        second.id = "case2"
        first.expected = second.expected = False
        self.suite.write_text(json.dumps({"cases": [x.model_dump(mode="json") for x in (first,second)]}))
        self.assertEqual(self.invoke("check", "--suite", self.suite), 0)
