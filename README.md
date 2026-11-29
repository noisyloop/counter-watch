# Counter-Watch

**Observe behavior, not just device signatures.**

Counter-Watch is a lightweight, local-first wireless and network privacy monitor written in Python. It helps you understand what nearby Bluetooth devices and electronics on your own network are doing, without requiring a product-specific signature for every gadget.

Inspired by [anti-gtfo](https://github.com/noisyloop/anti-gtfo), with an emphasis on generic network behavior, low overhead and explainable observations.

> Development preview. Not a spyware detector or a guarantee that a device is safe. Runtime, hardware compatibility and detection accuracy have not yet been fully validated.

## Features

- Bluetooth Low Energy discovery, coarse advertisement fingerprints and smoothed RSSI.
- IPv4 and IPv6 outbound traffic monitoring and observed local host inventory.
- New-device inspection mode with a session baseline.
- New destination and elevated outbound byte observations.
- Recurring traffic burst detection.
- Optional visible DNS query monitoring.
- Optional offline IP country identification using a local MMDB database.
- Trusted IP and BLE fingerprint configuration.
- Live terminal dashboard, bounded in-memory observations and no built-in telemetry or cloud lookups.

## Quick start

Requires Python 3.10 or later.

```bash
git clone https://github.com/noisyloop/counter-watch.git
cd counter-watch
python -m venv .venv
```

Activate the environment:

- Linux/macOS: `source .venv/bin/activate`
- Windows PowerShell: `.venv\Scripts\Activate.ps1`

```bash
python -m pip install -r requirements.txt
python -B main.py --ble
```

Linux requires BlueZ and a compatible adapter. macOS does not support Bleak passive scanning; explicitly use `--ble --active` there. Windows requires a compatible BLE adapter. Network capture requires appropriate OS permissions and libpcap or Npcap.

## Inspect a new gadget

Keep the gadget off during the baseline, then power it on when the dashboard switches to inspection.

```bash
python -B main.py --ble --inspect 60
```

New observations are candidates for investigation, not proof that the gadget generated them.

## Monitor your network

Use only networks and devices you own or are authorized to monitor. Replace the example interface and subnet with your actual settings.

```bash
python -B main.py --interface eth0 --subnet 192.168.1.0/24 --inspect 60
```

For dual-stack monitoring, provide comma-separated authorized IPv4 and IPv6 CIDRs. A gateway or mirrored interface is generally needed to see other household devices; an ordinary laptop capture may only see its own traffic.

Optional DNS and offline country lookup:

```bash
python -B main.py --interface eth0 --subnet 192.168.1.0/24 --dns --country-db GeoLite2-Country.mmdb
```

Obtain a compatible country database separately from its provider. No database is bundled or automatically downloaded. DNS names are sensitive, opt-in, and not automatically associated with destination IPs.

## Options

| Option | Purpose |
| --- | --- |
| `--ble` | Bluetooth discovery |
| `--active` | Explicitly allow active BLE scanning |
| `--interface` | Network capture interface |
| `--subnet` | Authorized comma-separated CIDRs |
| `--inspect` | Baseline duration in seconds |
| `--upload-bytes` | Minimum elevated traffic threshold (default 1,000,000 bytes) |
| `--dns` | Display visible DNS queries |
| `--country-db` | Local country MMDB path |
| `--config` | Optional trusted-device JSON file |

Copy `config.example.json` to a local configuration file and add known IP addresses or BLE fingerprints. Trusted entries remain visible but review labels are suppressed. IPs can change and fingerprints can collide.

## Interpreting observations

Elevated traffic requires at least the configured byte threshold and three times the observed baseline peak. Recurring bursts require at least five burst starts with approximately regular intervals. Both can occur during normal updates, synchronization or keepalives.

Packet counts include headers and retransmissions; observed bytes are not application upload sizes. Encrypted DNS, cellular radios and non-broadcasting devices may be invisible. Country estimates do not establish ownership, intent or exact server location.

## Privacy

Observations are held in bounded session memory. No packet capture files or payload archives are written by the application. DNS display is optional. The tool does not block traffic, change firewall settings or contact external lookup services.

## Development and tests

```bash
python -B -m unittest discover -s tests
```

[GitHub Actions](https://github.com/noisyloop/counter-watch/actions) is configured for Linux, macOS and Windows with Python 3.10 and 3.13. Passing runs and physical hardware testing still need verification.

| File | Role |
| --- | --- |
| main.py | CLI, capture and terminal UI |
| monitor.py | Network observations and inventory |
| inspection.py | Baseline and behavior rules |
| metadata.py | DNS and offline country metadata |
| tests/ | Unit tests |

See [USAGE.md](USAGE.md) for additional details.

## Roadmap

- [ ] Verify automated tests and physical hardware compatibility.
- [ ] Hardware-free demo and capture visibility diagnostics.
- [ ] Configurable smart-glasses signatures and signal locator.
- [ ] Wi-Fi discovery and offline manufacturer identification.
- [ ] Performance benchmarks and release packaging.
- [ ] Optional IoT isolation assistance and external sensor support.

## License

[MIT](LICENSE).
