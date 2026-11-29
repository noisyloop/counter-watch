import unittest
from monitor import Monitor

class TestMonitor(unittest.TestCase):
    def test_scope_and_expiry(self):
        m = Monitor("192.168.1.0/24")
        m.observe("192.168.1.2","8.8.8.8",100,10)
        m.observe("192.168.2.2","8.8.8.8",200,10)
        m.observe("192.168.1.2","192.168.1.3",200,10)
        self.assertEqual(m.snapshot(11),[("192.168.1.2","8.8.8.8",100,1)])
        self.assertEqual(m.snapshot(71),[])
