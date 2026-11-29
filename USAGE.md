# Counter-Watch development preview

Python 3.10+. Install with `python -m pip install -r requirements.txt`.
Run `python -B main.py --ble` for passive discovery, or explicitly add
`--active` on macOS (which does not support Bleak passive scanning).
Linux needs BlueZ; Windows needs a BLE adapter. Packet capture requires
OS capture permissions and libpcap (Linux/macOS) or Npcap (Windows).

On a network you own/administer, run:
`python -B main.py --interface eth0 --subnet 192.168.1.0/24`
Replace interface and subnet with your actual authorized scope.
Whole-network visibility requires a gateway or mirrored interface.
IPv4 and IPv6 public-destination packet metadata is summarized. Counts include
headers and retransmissions and are bounded approximations, not application
upload sizes. No payloads or packet files are retained. No external lookups.
BLE fingerprints are coarse groups and may collide or split.

Run tests: `python -B -m unittest discover -s tests`.
This is a preview, not a spyware detector. No automated verdicts,
locator or smart-glasses classification yet. Physical
hardware and cross-platform testing remain required.

## New purchase inspection
Run with --inspect 60 to learn a 60-second baseline before powering on a
new gadget. Use --ble, or the authorized interface/subnet options above.
New observations are not proof of association with the gadget.
--upload-bytes sets the minimum elevated observed-byte threshold (default
1000000); the rule also requires three times the baseline peak. Use a
baseline of at least 60 seconds for meaningful rolling-window comparison.
Periodic burst rules are connected to live capture. Baselines are bounded and discarded on exit.
Tests are provided but have not been executed in this environment.

## Network metadata
Use --subnet with comma-separated authorized IPv4 and IPv6 CIDRs.
Add --dns to display recent visible DNS query names from scoped sources.
DNS names can reveal private browsing activity; enable only on authorized
networks. Encrypted DNS and cached queries may not be visible. Queries
are not evidence of a successful connection and are not linked to IPs.
Add --country-db /path/to/GeoLite2-Country.mmdb to use a separately obtained
local MaxMind-compatible country database. No automatic download or lookup
service is used. Country is approximate and does not establish ownership,
physical server location or malicious behavior.

## Inventory and trust
Local host inventory shows scoped IP sources observed in the last minute,
including local-only traffic. It is not an active Wi-Fi scan or a complete
device list. Copy config.example.json to config.json and add known BLE
fingerprints or IP addresses; run with --config config.json. Trusted
entries remain visible but their review labels are suppressed. IP addresses
can be reassigned and BLE fingerprints can collide; review trust regularly.
Recurring bursts require at least five burst starts with roughly regular
intervals (20 percent tolerance, at least ten seconds). Normal cloud
keepalives can trigger this informational label.
