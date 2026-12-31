import copy
import random
import unittest
import tempfile
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from xml.etree import ElementTree as ET

from missing_alert.engine import evaluate, replay, run
from missing_alert.reports import markdown, junit
from missing_alert.rules import load, RULES
from missing_alert.schema import Case, Suite, read_suite
from missing_alert.twin import PROFILES, logons, scenario


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ruleset = load()
        cls.rules = cls.ruleset[0]

    def case(self, events, rule="failed_logons", expected=True, count=None, repair=False):
        case = Case(id="T1", rule=rule, expected=expected,
                    expected_events=count or len(events), events=events)
        return evaluate(case, self.rules[rule], repair)

    def test_profile_contracts(self):
        contract = {"baseline":20, "drift":19, "mapped":20, "outage":18, "delay":19,
                    "duplicate":20, "incident":16, "repaired":20}
        self.assertEqual(set(contract), set(PROFILES))
        for profile, passed in contract.items():
            with self.subTest(profile=profile):
                result = run(profile, self.ruleset)
                self.assertEqual(result["summary"]["passed"], passed)
                self.assertEqual(result["ok"], passed == 20)

    def test_every_rule_has_both_controls(self):
        suite = scenario("baseline")
        for k in self.rules:
            self.assertEqual({c.expected for c in suite.cases if c.rule == k}, {True, False})

    def test_same_input_repaired(self):
        a,b = [run(p,self.ruleset) for p in ("drift","mapped")]
        self.assertEqual(a["input_digest"], b["input_digest"])
        self.assertEqual(a["results"][0]["issues"], {"alias":1})
        self.assertEqual(b["results"][0]["statuses"]["mapped"], 1)

    def test_incident(self):
        result = run("incident", self.ruleset)
        self.assertEqual(result["summary"]["missed"], 3)
        self.assertEqual(result["summary"]["duplicates"], 1)
        self.assertEqual(result["summary"]["incomplete"], 1)
        self.assertEqual(result["summary"]["unique"], 94)

    def test_no_data_is_not_a_pass(self):
        result = self.case([], expected=False, count=11)
        self.assertEqual(result["verdict"], "incomplete")
        self.assertIsNone(result["max_delay"])

    def test_half_open_window(self):
        self.assertEqual(self.case(logons(11,30))["peak"],10)
        self.assertTrue(self.case(logons(11,29))["observed"])

    def test_exact_threshold(self):
        self.assertFalse(self.case(logons(10))["observed"])
        self.assertEqual(self.case(logons(11))["first"],11)
        self.assertEqual(self.case(logons(8,61))["peak"],5)

    def test_out_of_order(self):
        self.assertEqual(self.case(logons(11)[::-1])["first"],1)

    def test_group_isolation(self):
        rows=logons(11)
        rows[-1].fields["source_ip"]="192.0.2.101"
        self.assertEqual(self.case(rows)["peak"],10)
        self.assertEqual(self.case(logons(11,users=2))["peak"],6)

    def test_distinct(self):
        self.assertEqual(self.case(logons(9,users=4),"many_accounts")["peak"],4)
        self.assertTrue(self.case(logons(6,users=5),"many_accounts")["observed"])

    def test_dedup_and_uid_conflict(self):
        rows=logons(10)
        rows.append(copy.deepcopy(rows[0]))
        self.assertEqual(self.case(rows,expected=False,count=10)["verdict"],"pass")
        rows[-1].fields["user"]="other"
        self.assertEqual(self.case(rows,expected=False,count=10)["issues"],{"conflict":1})

    def test_source_and_missing_field(self):
        rows=logons(11)
        rows[0].source="wrong"
        rows[1].fields.pop("user")
        rows[2].fields["EventID"]="4625"
        self.assertEqual(self.case(rows)["issues"],{"source":1,"field":2})

    def test_alias_conflict(self):
        rows=logons(11)
        rows[0].fields["src_ip"]="192.0.2.1"
        self.assertEqual(self.case(rows,repair=True)["issues"],{"field":1})

    def test_delay_boundary(self):
        rows=logons(11)
        rows[0].received=rows[0].timestamp + timedelta(seconds=60)
        self.assertTrue(self.case(rows)["observed"])
        rows[0].received+=timedelta(microseconds=1)
        self.assertEqual(self.case(rows)["issues"],{"late":1})

    def test_siembackend_disagreement(self):
        r=replay(read_suite(Path("examples/investigate.json")), repair=True, ruleset=self.ruleset)
        self.assertEqual(r["results"][0]["verdict"],"siem")
        self.assertFalse(r["ok"])

    def test_changed_threshold_caught(self):
        rules=self.rules.copy()
        rules["failed_logons"]=replace(rules["failed_logons"],threshold=10)
        report=run("baseline",(rules,"changed"))
        self.assertGreater(report["summary"]["unexpected"],0)

    def test_rule_loader_rejects_unsupported_syntax(self):
        src=RULES/"failed_logons.yml"
        with tempfile.TemporaryDirectory() as d:
            for change in ["condition: selection or other","condition: selection\n    condition: selection"]:
                (Path(d)/src.name).write_text(src.read_text().replace("condition: selection",change))
                with self.assertRaises(ValueError):
                    load(Path(d))

    def test_unknown_rule(self):
        s=scenario("baseline")
        s.cases[0].rule="not_installed"
        with self.assertRaises(ValueError):
            replay(s,ruleset=self.ruleset)

    def test_reports_do_not_include_values(self):
        r=run("incident",self.ruleset)
        self.assertNotIn("203.0.113.45",str(r))
        self.assertNotIn("jdoe",markdown(r))
        self.assertEqual(len(ET.fromstring(junit(r)).findall(".//failure")),4)

    def test_against_exhaustive_reference(self):
        rng=random.Random(131)
        for _ in range(100):
            rows=logons(rng.randrange(2,38),gap=rng.randrange(1,100),users=rng.randrange(2,8))
            rng.shuffle(rows)
            peak=0
            for r in rows:
                recent=[x for x in rows if 0 <= (r.timestamp-x.timestamp).total_seconds() < 300]
                peak=max(peak,len({x.fields["user"] for x in recent}))
            self.assertEqual(self.case(rows,"many_accounts")["peak"],peak)
