import json
import unittest
from pathlib import Path
from cryptoscope.adaptive import adaptive
from validation.resilience import fixed, replay, study


class AdaptiveTests(unittest.TestCase):
    def test_replication(self):
        self.assertEqual(list(study()), json.loads(Path('validation/resilience.json').read_text()))

    def test_fixture(self):
        case = json.loads(Path('examples/releases.json').read_text())
        for losses in (0,1):
            result = adaptive(case, losses)
            self.assertEqual(replay(case,result), result['worst_cost'])
            self.assertLessEqual(result['worst_cost'], fixed(case, losses))

    def test_branching(self):
        case = dict(costs=dict(x=1,y=1,z=1), observed={},
                    builds=dict(a=dict(x='0',y='0'), b=dict(x='0',y='1'),
                                c=dict(x='1',z='0'), d=dict(x='1',z='1')))
        self.assertEqual(fixed(case,0), 3)
        self.assertEqual(adaptive(case)['worst_cost'], 2)
        self.assertIsNone(adaptive(case,1)['worst_cost'])
        with self.assertRaises(ValueError):
            adaptive(case,budget=1)
        case['observed'] = {'x':'9'}
        self.assertEqual(adaptive(case)['status'], 'inconsistent')
