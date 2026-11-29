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
Only IPv4 public-destination packet metadata is summarized. Counts include
headers and retransmissions and are bounded approximations, not application
upload sizes. No payloads or packet files are retained. No external lookups.
BLE fingerprints are coarse groups and may collide or split.

Run tests: `python -B -m unittest discover -s tests`.
This is a preview, not a spyware detector. No automated verdicts, geo-IP,
locator or smart-glasses classification yet. Physical
hardware and cross-platform testing remain required.

## New purchase inspection
Run with --inspect 60 to learn a 60-second baseline before powering on a
new gadget. Use --ble, or the authorized interface/subnet options above.
New observations are not proof of association with the gadget.
--upload-bytes sets the minimum elevated observed-byte threshold (default
1000000); the rule also requires three times the baseline peak. Use a
baseline of at least 60 seconds for meaningful rolling-window comparison.
Periodic burst rules exist as a standalone helper but are not connected
to live capture yet. Baselines are bounded and discarded on exit.
Tests are provided but have not been executed in this environment.
