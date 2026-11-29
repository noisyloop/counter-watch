import sys
sys.dont_write_bytecode = True
import argparse
import asyncio
import hashlib
import json
from collections import OrderedDict
from time import monotonic
from rich.live import Live
from rich.table import Table
from monitor import Monitor

async def run(args):
    devices = OrderedDict()
    monitor = Monitor(args.subnet) if args.subnet else None
    scanner = sniffer = None

    def advertisement(device, adv):
        # Coarse grouping, not a unique physical identity.
        key = hashlib.sha256(repr((adv.local_name, sorted(adv.service_uuids),
            sorted((k, len(v)) for k,v in adv.manufacturer_data.items()))).encode()).hexdigest()[:12]
        now = monotonic()
        old = devices.get(key)
        rssi = adv.rssi if old is None else .25 * adv.rssi + .75 * old[1]
        devices[key] = (adv.local_name or "Unnamed", rssi, now,
                        old[3] if old else now)
        devices.move_to_end(key)
        while len(devices) > 2048:
            devices.popitem(last=False)

    try:
        if args.ble:
            from bleak import BleakScanner
            scanner = BleakScanner(advertisement, scanning_mode="active" if args.active else "passive")
            await scanner.start()
        if monitor:
            from scapy.all import AsyncSniffer, IP
            def packet(p):
                if IP in p:
                    monitor.observe(p[IP].src, p[IP].dst, len(p[IP]))
            sniffer = AsyncSniffer(iface=args.interface, store=False, prn=packet,
                                   filter="ip")
            sniffer.start()
        with Live(refresh_per_second=4) as live:
            while True:
                table = Table(title="Counter-Watch | observations, not spyware verdicts")
                for col in ("Source", "Identity", "Observation"):
                    table.add_column(col)
                now = monotonic()
                for key, (name, rssi, last, first) in list(devices.items()):
                    if now-last > 60:
                        del devices[key]
                        continue
                    table.add_row("BLE", key, f"{name[:60]} | {rssi:.0f} dBm | seen {now-first:.0f}s")
                if monitor:
                    for src,dst,size,count in monitor.snapshot():
                        table.add_row(src,dst,f"{size:,} observed bytes / {count} packets (60s)")
                if sniffer and not sniffer.running:
                    raise RuntimeError("Packet capture stopped; check capture permissions and interface")
                live.update(table)
                await asyncio.sleep(.5)
    finally:
        if scanner:
            await scanner.stop()
        if sniffer and sniffer.running:
            sniffer.stop()
        devices.clear()
        if monitor:
            monitor.flows.clear()

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Local authorized wireless and network observations")
    p.add_argument("--ble", action="store_true")
    p.add_argument("--active", action="store_true", help="Explicitly permit BLE scan requests")
    p.add_argument("--interface")
    p.add_argument("--subnet", help="Authorized local IPv4 CIDR")
    a = p.parse_args()
    if not a.ble and not a.subnet:
        p.error("Choose --ble or --subnet")
    if a.subnet and not a.interface:
        p.error("--subnet requires --interface")
    try:
        asyncio.run(run(a))
    except KeyboardInterrupt:
        pass
