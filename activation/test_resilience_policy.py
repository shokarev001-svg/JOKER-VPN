import unittest
from dataclasses import replace
from capacity_planner import Node
from resilience_policy import Health, recommend

P = Health(Node("primary",100,10,20,20,20,1000),3,0,True,True)
R = Health(Node("reserve",100,10,20,20,20,1000),0,2,True,True)

class RecoveryTests(unittest.TestCase):
    def decision(self, p=P, reserves=(R,), **kw):
        return recommend(p,reserves,**({"now":1000,"subscription_valid":True,
                          "technical_fault_confirmed":True} | kw))
    def test_confirmed_technical_fault(self):
        self.assertEqual(self.decision()["node"],"reserve")
        self.assertEqual(self.decision()["action"],"recommend_reserve")
    def test_healthy_primary_retained(self):
        self.assertEqual(self.decision(replace(P,failures=0,successes=2))["action"],"keep")
    def test_unknown_fault(self):
        self.assertEqual(self.decision(technical_fault_confirmed=False)["action"],"review")
        self.assertEqual(self.decision(replace(P,failures=2))["action"],"review")
    def test_no_unauthorized_failover(self):
        for kwargs in ({"subscription_valid":False},{"administrative_hold":True}):
            self.assertEqual(self.decision(**kwargs)["action"],"hold")
        self.assertEqual(self.decision(replace(P,legal_hold=True))["action"],"hold")
    def test_ineligible_reserves(self):
        for r in (replace(R,approved=False),replace(R,rights_current=False),
                  replace(R,legal_hold=True),replace(R,successes=1),
                  replace(R,node=replace(R.node,observed_at=909)),
                  replace(R,node=replace(R.node,cpu=85)),
                  replace(R,node=replace(R.node,state="offline"))):
            self.assertIsNone(self.decision(reserves=(r,))["node"])
    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            self.decision(reserves=(P,))
        with self.assertRaises(ValueError):
            self.decision(now=True)
        with self.assertRaises(ValueError):
            replace(R,failures=1)
    def test_stale_primary(self):
        self.assertEqual(self.decision(now=1091)["reason"],"stale_primary")
