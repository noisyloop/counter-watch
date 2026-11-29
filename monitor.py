"""Read-only traffic metadata for an explicitly authorized IPv4 network."""
from collections import OrderedDict, deque
from ipaddress import ip_network, ip_address
from threading import Lock
from time import monotonic

class Monitor:
    def __init__(self, subnet, limit=2048):
        self.network = ip_network(subnet, strict=False)
        if self.network.version != 4:
            raise ValueError("IPv4 subnet required")
        self.limit = limit
        self.flows = OrderedDict()
        self.lock = Lock()

    def observe(self, src, dst, size, now=None):
        if ip_address(src) not in self.network or not ip_address(dst).is_global:
            return
        now = monotonic() if now is None else now
        key = (src, dst)
        with self.lock:
            samples = self.flows.setdefault(key, deque(maxlen=4096))
            samples.append((now, size))
            self.flows.move_to_end(key)
            while len(self.flows) > self.limit:
                self.flows.popitem(last=False)

    def snapshot(self, now=None):
        now = monotonic() if now is None else now
        rows = []
        with self.lock:
            for key, samples in list(self.flows.items()):
                while samples and samples[0][0] < now - 60:
                    samples.popleft()
                if not samples:
                    del self.flows[key]
                    continue
                rows.append((*key, sum(s for _, s in samples), len(samples)))
        return sorted(rows, key=lambda row: row[2], reverse=True)
