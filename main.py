import sys
sys.dont_write_bytecode = True
import argparse
import asyncio
import hashlib
import json
from ipaddress import ip_address
from inspection import Inspection
from rich.text import Text
from collections import OrderedDict
from time import monotonic
from rich.live import Live
from rich.table import Table
from monitor import Monitor
from metadata import Metadata

async def run(args):
    devices = OrderedDict()
    trusted = json.load(open(args.config, encoding='utf-8')) if args.config else {}
    trusted_ble = set(trusted.get('ble', []))
    trusted_ips = {str(ip_address(ip)) for ip in trusted.get('ips', [])}
    monitor = Monitor(args.subnet) if args.subnet else None
    scanner = sniffer = None
    metadata = Metadata(monitor.networks, args.country_db) if monitor else None
    inspection = Inspection(monotonic(), args.inspect, upload=args.upload_bytes) if args.inspect else None

    def advertisement(device, adv):
        # Coarse grouping, not a unique physical identity.
        key = hashlib.sha256(repr((adv.local_name, sorted(adv.service_uuids),
            sorted((k, len(v)) for k,v in adv.manufacturer_data.items()))).encode()).hexdigest()[:12]
        now = monotonic()
        if inspection:
            inspection.compare(('ble', key), now)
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
            from scapy.all import AsyncSniffer, IP, IPv6, DNS, DNSQR
            def packet(p):
                layer = p.getlayer(IP) or p.getlayer(IPv6)
                if layer is None:
                    return
                monitor.observe(layer.src, layer.dst, len(layer))
                if args.dns and DNS in p and p[DNS].qr == 0 and DNSQR in p:
                    name = p[DNSQR].qname.decode("ascii", errors="replace")
                    metadata.dns(layer.src, name)
            sniffer = AsyncSniffer(iface=args.interface, store=False, prn=packet,
                                   filter="ip or ip6")
            sniffer.start()
            await asyncio.sleep(.5)
        with Live(refresh_per_second=4) as live:
            while True:
                phase = "" if not inspection else (" | Baseline: keep new gadget off" if monotonic() < inspection.deadline else " | Inspection: power on gadget")
                table = Table(title="Counter-Watch | observations, not spyware verdicts" + phase)
                for col in ("Source", "Identity", "Observation"):
                    table.add_column(col)
                now = monotonic()
                for key, (name, rssi, last, first) in list(devices.items()):
                    if now-last > 60:
                        del devices[key]
                        continue
                    label = 'Trusted' if key in trusted_ble else (inspection.compare(("ble", key), now) if inspection else "")
                    table.add_row("BLE", key, Text(f"{name[:60]} | {rssi:.0f} dBm | seen {now-first:.0f}s | {label}"))
                if monitor:
                    for src,dst,size,count in monitor.snapshot():
                        label = inspection.traffic((src,dst),size,now) if inspection else ""
                        if monitor.periodic(src,dst,now):
                            label += '; recurring bursts'
                        if src in trusted_ips:
                            label = 'Trusted'
                        table.add_row(src,dst,f"{size:,} observed bytes / {count} packets (60s) | {metadata.country(dst)} | {label}")
                    for source in monitor.hosts(now):
                        table.add_row(source, 'Observed local host', 'Trusted' if source in trusted_ips else 'Seen within 60s')
                    for source, name in metadata.recent(now):
                        table.add_row(source, "DNS query", Text(name))
                if sniffer and not sniffer.running:
                    raise RuntimeError("Packet capture stopped; check capture permissions and interface")
                live.update(table)
                await asyncio.sleep(.5)
    finally:
        try:
            if sniffer and sniffer.running:
                sniffer.stop()
        finally:
            if scanner:
                await scanner.stop()
        devices.clear()
        if monitor:
            monitor.flows.clear()
        if metadata:
            metadata.close()

if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Local authorized wireless and network observations")
    p.add_argument("--ble", action="store_true")
    p.add_argument("--active", action="store_true", help="Explicitly permit BLE scan requests")
    p.add_argument("--interface")
    p.add_argument("--subnet", help="Authorized IPv4/IPv6 CIDRs, comma separated")
    p.add_argument("--inspect", type=int, default=0, help="Baseline duration in seconds; 0 disables")
    p.add_argument("--upload-bytes", type=int, default=1000000)
    p.add_argument("--dns", action="store_true", help="Opt in to displaying visible DNS query names")
    p.add_argument("--country-db", help="Local MaxMind country MMDB file")
    p.add_argument("--config", help="Optional JSON trusted device list")
    a = p.parse_args()
    if a.inspect < 0 or a.upload_bytes <= 0:
        p.error("Invalid inspection duration or byte threshold")
    if not a.ble and not a.subnet:
        p.error("Choose --ble or --subnet")
    if a.subnet and not a.interface:
        p.error("--subnet requires --interface")
    try:
        asyncio.run(run(a))
    except KeyboardInterrupt:
        pass
