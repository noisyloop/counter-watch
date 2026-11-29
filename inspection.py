"""Bounded session-only baseline comparison and explainable traffic rules."""
from collections import OrderedDict, deque
from statistics import median

class Inspection:
    def __init__(self, start, seconds=60, limit=4096, upload=1000000):
        self.deadline = start + seconds
        self.limit = limit
        self.upload = upload
        self.baseline = set()
        self.saturated = False
        self.peaks = OrderedDict()
        self.events = OrderedDict()

    def compare(self, key, now):
        if now < self.deadline:
            if len(self.baseline) < self.limit:
                self.baseline.add(key)
            elif key not in self.baseline:
                self.saturated = True
            return "Learning"
        if key not in self.baseline:
            return "New observation" if not self.saturated else "Not in incomplete baseline"
        return "Previously observed"

    def traffic(self, key, size, now):
        label = self.compare(("network", *key), now)
        if now < self.deadline:
            self.peaks[key] = max(size, self.peaks.get(key, 0))
            self.peaks.move_to_end(key)
            if len(self.peaks) > self.limit:
                self.peaks.popitem(last=False)
        elif size >= max(self.upload, 3 * self.peaks.get(key, 0)):
            label += "; elevated observed bytes"
        return label

    def burst(self, key, now):
        # Group packets into bursts separated by at least five seconds.
        last, starts = self.events.get(key, (None, deque(maxlen=8)))
        if last is None or now-last >= 5:
            starts.append(now)
        self.events[key] = (now, starts)
        self.events.move_to_end(key)
        if len(self.events) > self.limit:
            self.events.popitem(last=False)

    def periodic(self, key):
        item = self.events.get(key)
        if not item or len(item[1]) < 5:
            return False
        starts = list(item[1])
        gaps = [b-a for a,b in zip(starts, starts[1:])]
        center = median(gaps)
        return center >= 10 and all(abs(g-center) <= .2*center for g in gaps)
