import unittest
from dataclasses import replace
from capacity_planner import Node, plan

BASE = Node("ams",100,10,20,20,20,1000)

class CapacityTests(unittest.TestCase):
    def test_select(self):
        self.assertEqual(plan([replace(BASE,name="other",cpu=40),BASE],1000)["node"],"ams")
    def test_thresholds(self):
        self.assertEqual(plan([replace(BASE,cpu=70)],1000)["statuses"]["ams"],"warning")
        for kwargs in ({"cpu":85},{"memory":85},{"network":85},{"assigned":85},{"assigned":84},{"observed_at":909},{"observed_at":1001},{"state":"offline"},{"state":"draining"}):
            self.assertIsNone(plan([replace(BASE,**kwargs)],1000)["node"])
    def test_invalid(self):
        with self.assertRaises(ValueError):
            plan([BASE,BASE],1000)
        with self.assertRaises(ValueError):
            replace(BASE,capacity=0)
        self.assertIsNone(plan([],1000)["node"])
    def test_simulated_100k(self):
        nodes=[replace(BASE,name=f"node-{i:04d}",capacity=250,assigned=100) for i in range(1000)]
        self.assertEqual(sum(n.assigned for n in nodes),100000)
        self.assertEqual(plan(nodes,1000)["node"],"node-0000")
