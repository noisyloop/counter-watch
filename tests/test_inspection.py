import unittest
from inspection import Inspection

class TestInspection(unittest.TestCase):
    def test_baseline(self):
        i = Inspection(0, 60)
        self.assertEqual(i.compare(("ble","a"), 1), "Learning")
        self.assertEqual(i.compare(("ble","a"), 61), "Previously observed")
        self.assertEqual(i.compare(("ble","b"), 61), "New observation")

    def test_bytes(self):
        i = Inspection(0, 60, upload=100)
        i.traffic(("a","b"), 50, 1)
        self.assertNotIn("elevated", i.traffic(("a","b"), 149, 61))
        self.assertIn("elevated", i.traffic(("a","b"), 150, 61))

    def test_periodic(self):
        i = Inspection(0)
        for t in range(0, 300, 60):
            i.burst("a", t)
            i.burst("a", t+1)
        self.assertTrue(i.periodic("a"))

    def test_capacity(self):
        i = Inspection(0, limit=1)
        i.compare("a", 1)
        i.compare("b", 2)
        self.assertEqual(i.compare("b", 61), "Not in incomplete baseline")
