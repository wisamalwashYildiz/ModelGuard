import unittest
from experiments.operational_cost_analysis import estimate
M='modelguard_scoped_semantic_transfer'; F='full_executable_reassessment'
class CostTests(unittest.TestCase):
    def test_full(self): self.assertAlmostEqual(estimate(1000,0,F)['labor_minutes'],5000)
    def test_no_reuse_overhead(self): self.assertGreater(estimate(100,0,M)['cost_usd'],estimate(100,0,F)['cost_usd'])
    def test_conservation(self):
        x=estimate(168,66/168,M); self.assertAlmostEqual(x['expected_reused'],66); self.assertAlmostEqual(x['expected_reassessed'],102)
    def test_cheap_negative(self): self.assertGreater(estimate(1000,66/168,M,manual=0)['cost_usd'],estimate(1000,0,F,manual=0)['cost_usd'])
    def test_invalid(self):
        with self.assertRaises(ValueError): estimate(0,0,M)
        with self.assertRaises(ValueError): estimate(10,1.1,M)
        with self.assertRaises(ValueError): estimate(10,.1,F)
    def test_overhead(self): self.assertGreater(estimate(1000,.4,M,overhead_scale=2)['cost_usd'],estimate(1000,.4,M)['cost_usd'])
