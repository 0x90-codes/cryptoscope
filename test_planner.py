import json
import unittest
from pathlib import Path

from cryptoscope.planner import plan
from validation.oracle import cases, oracle


class PlannerTests(unittest.TestCase):
    def setUp(self):
        self.case = json.loads(Path('examples/releases.json').read_text())

    def test_known_optimum(self):
        result = plan(self.case)
        self.assertEqual(result['selected'], ['agent','worker'])
        self.assertEqual((result['cost'], result['greedy_cost']), (8,10))
        self.assertEqual(len(result['witnesses']), 120)

    def test_random_oracle(self):
        for _, case in cases(count=25):
            result = plan(case)
            self.assertEqual(result['cost'], oracle(case))
            rows = case['builds']
            self.assertEqual(len(result['witnesses'])+len(result['unresolved']), 28)
            for witness in result['witnesses']:
                a,b = witness['pair']
                field = witness['field']
                self.assertIn(field, result['selected'])
                self.assertNotEqual(rows[a][field], rows[b][field])

    def test_missing_values_are_not_evidence(self):
        case = dict(costs={'x':1}, builds={'a':{},'b':{'x':'1'},'c':{'x':'2'}}, observed={'x':'1'})
        result = plan(case)
        self.assertEqual(result['unresolved'], [['a','b']])
        self.assertEqual(result['status'], 'partial')

    def test_observation(self):
        self.case['observed'] = self.case['builds']['release-0000']
        self.assertEqual(plan(self.case)['status'], 'unique')
        self.case['observed'] = {'agent':'absent'}
        self.assertEqual(plan(self.case)['status'], 'inconsistent')

    def test_budget(self):
        result = plan(self.case, budget=1)
        self.assertFalse(result['minimum_proven'])
        self.assertEqual(result['cost'], 10)

    def test_input(self):
        for value in (True,0,-1,1.1,'4'):
            self.case['costs']['agent'] = value
            with self.assertRaises(ValueError):
                plan(self.case)
