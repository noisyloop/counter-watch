import unittest
from monitor import Monitor
from metadata import Metadata

class TestMetadata(unittest.TestCase):
    def test_ipv6(self):
        m = Monitor("192.168.1.0/24,fd00::/64")
        m.observe("fd00::2","2606:4700::1111",100,10)
        m.observe("fd01::2","2606:4700::1111",100,10)
        self.assertEqual(m.snapshot(11),[("fd00::2","2606:4700::1111",100,1)])

    def test_dns(self):
        m = Metadata(Monitor("192.168.1.0/24").networks)
        m.dns("192.168.1.2","Example.COM.",10)
        m.dns("192.168.2.2","outside.example",10)
        self.assertEqual(m.recent(11),[("192.168.1.2","example.com")])
        self.assertEqual(m.recent(71),[])
        self.assertEqual(m.country("8.8.8.8"),"Unknown")
        m.close()
