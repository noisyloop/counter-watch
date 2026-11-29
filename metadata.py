from collections import OrderedDict
from ipaddress import ip_address
from threading import Lock
from time import monotonic

class Metadata:
    def __init__(self, networks, country_db=None, limit=2048):
        self.networks = networks
        self.limit = limit
        self.lock = Lock()
        self.queries = OrderedDict()
        self.reader = None
        if country_db:
            import maxminddb
            self.reader = maxminddb.open_database(country_db)

    def dns(self, source, name, now=None):
        if not any(ip_address(source) in n for n in self.networks):
            return
        now = monotonic() if now is None else now
        name = name.rstrip(".").lower()[:253]
        if not name:
            return
        with self.lock:
            self.queries[(source, name)] = now
            self.queries.move_to_end((source, name))
            while len(self.queries) > self.limit:
                self.queries.popitem(last=False)

    def recent(self, now=None):
        now = monotonic() if now is None else now
        with self.lock:
            while self.queries and next(iter(self.queries.values())) < now-60:
                self.queries.popitem(last=False)
            return list(self.queries)[-20:]

    def country(self, address):
        if not self.reader:
            return "Unknown"
        record = self.reader.get(address) or {}
        return record.get("country", {}).get("iso_code", "Unknown")

    def close(self):
        if self.reader:
            self.reader.close()
        self.queries.clear()
