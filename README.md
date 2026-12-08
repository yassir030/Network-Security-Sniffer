# Network Security Sniffer 🛡️

A Python + Scapy tool for **authorized network security labs**. It supports passive network metadata monitoring and an explicit ARP lab-test mode. The ARP functionality is retained; it is not enabled by default.

> **Authorization:** Use this project only on networks and devices you own or have explicit permission to assess. ARP testing changes local network ARP tables and can interrupt connectivity. A bug-bounty program's permission does not automatically authorize testing on your own or someone else's local network; stay within the program's written scope.

## Features

- **Passive monitoring (default):** protocol packet counts, DNS query names, and HTTP request host/path metadata.
- **ARP lab-test mode:** retained for controlled, authorized local-network MITM labs.
- **Safer cleanup:** attempts to re-announce both original ARP mappings and restores the previous Linux IPv4 forwarding value.
- **Explicit configuration:** choose the network interface, target, gateway, duration, and optional log file.
- **Safer parsing:** handles unexpected byte sequences without assuming UTF-8.
- **Privacy-conscious logging:** records metadata only; does not inspect HTTP bodies or collect passwords, tokens, cookies, or other credentials.
- **Session summary:** displays protocol counts and the most frequently observed DNS names and HTTP hosts.

## Requirements

- Python 3.10 or newer
- Linux is required for ARP lab-test mode.
- Scapy and packet-capture permissions are required. On Linux, packet capture usually needs `sudo` or suitable packet-capture capabilities.

## Installation

```bash
git clone https://github.com/yassir030/Network-Security-Sniffer.git
cd Network-Security-Sniffer

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage

### 1. Passive monitoring (default)

```bash
sudo .venv/bin/python network_sniffer.py
```

Select a specific interface and run for 60 seconds:

```bash
sudo .venv/bin/python network_sniffer.py --interface eth0 --duration 60
```

Save a rotating log file:

```bash
sudo .venv/bin/python network_sniffer.py --interface eth0 --log-file sniffer.log
```

Press `Ctrl+C` to stop. The program prints a session summary when it exits.

### 2. ARP lab-test mode

ARP testing is **opt-in**. Run it only in a local lab where you have explicit authorization for both endpoints and the network infrastructure.

```bash
sudo .venv/bin/python network_sniffer.py \
  --arp-test \
  --interface eth0 \
  --target 192.168.1.25 \
  --gateway 192.168.1.1 \
  --duration 30
```

The gateway argument is optional; when omitted, the default IPv4 gateway is detected automatically. Before starting, the program asks you to type `AUTHORIZED`. If you do not confirm, the test does not start.

On shutdown, the program attempts to restore the genuine ARP mappings for both devices and restores the original Linux IPv4 forwarding setting. These recovery attempts reduce the chance of leaving the lab network altered, but no software can guarantee recovery if a device disconnects or the network drops packets. Check connectivity and the lab devices after every test.

**Important:** ARP operates on a local network segment. It is not a general-purpose way to test an internet-hosted bug-bounty target. Only use ARP mode when the local network and both endpoints are explicitly within your authorization.

## Options

| Option | Description |
|---|---|
| `--interface NAME` | Network interface. Defaults to Scapy's configured interface. |
| `--arp-test` | Explicitly enable ARP lab-test mode. |
| `--target IPv4` | Target device; required with `--arp-test`. |
| `--gateway IPv4` | Gateway address; auto-detected if omitted in ARP mode. |
| `--duration SECONDS` | Automatically stop after the given number of seconds. |
| `--log-file PATH` | Also write logs to a rotating file. |
| `--verbose` | Enable debug logging. |
| `--help` | Show all command-line options. |

## What the tool does not collect

The analyzer intentionally does not inspect HTTP request bodies or raw payloads. HTTP query strings are stripped before request paths are logged. It does not extract usernames, passwords, cookies, session tokens, or other credentials. HTTPS application contents remain encrypted and are not decoded by this tool.

## Tests

Run the built-in unit tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

The tests cover input validation, gateway handling, safe byte decoding, packet metadata parsing, and ARP mode argument handling. Scapy is installed automatically in the GitHub Actions test workflow.

## Troubleshooting

- **Permission denied:** start packet capture with the permissions required by your operating system. ARP mode on Linux requires elevated privileges.
- **Interface not found:** list your interfaces with `ip link` (Linux) and pass the exact name using `--interface`.
- **Could not resolve a device MAC:** confirm that the target and gateway are reachable on the same local network and that the selected interface is correct.
- **ARP cleanup warning:** manually inspect connectivity and the ARP tables of the lab devices before continuing with other tests.

## License

This project is distributed under the license in [`LICENSE`](LICENSE).
