import unittest
from monitor import Monitor

class TestInventory(unittest.TestCase):
    def test_local_only_host(self):
        m = Monitor("192.168.1.0/24")
        m.observe("192.168.1.2", "192.168.1.3", 100, 10)
        self.assertEqual(m.hosts(11), ["192.168.1.2"])
        self.assertEqual(m.snapshot(11), [])
        self.assertEqual(m.hosts(71), [])

    def test_live_periodic(self):
        m = Monitor("192.168.1.0/24")
        for t in range(0, 300, 60):
            m.observe("192.168.1.2", "8.8.8.8", 100, t)
        self.assertTrue(m.periodic("192.168.1.2", "8.8.8.8", 241))
        self.assertFalse(m.periodic("192.168.1.2", "8.8.8.8", 301))
