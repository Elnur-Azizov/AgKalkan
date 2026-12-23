<div align="center">

<img src="docs/icon.png" width="88" alt="">

# AgKalkan

**Live network monitor and intrusion detection for Windows. No Wireshark or Npcap needed.**

[**Download**](https://github.com/Elnur-Azizov/AgKalkan/releases/latest) · [Build from source](docs/gelistirme.md) · [Türkçe](README.md)

<img src="docs/demo.gif" alt="Live capture, per-app traffic, port scan alert and LAN devices" width="860">

</div>

> The user interface is currently in Turkish. An English interface is on the roadmap.

## What it does

- **Which app talks to whom?** Connections by process and domain name, with bytes sent and received.
- **Who is on my network?** LAN scan with vendor, host name, gateway and "new device" marks. No admin rights required.
- **Is anything suspicious?** Live rule-based alerts for port scans, ARP spoofing, SYN floods, DNS tunnelling and cleartext credentials, each with evidence and advice. Most rules map to MITRE ATT&CK.
- **What happened in this capture?** Opens `.pcap` / `.pcapng`, shows a layer tree with a hex view and exports HTML / CSV / JSON reports.

## Download

Get the installer (`...-kurulum.exe`) or the portable zip (`...-tasinabilir.zip`) from the [latest release](https://github.com/Elnur-Azizov/AgKalkan/releases/latest). Windows 10 1809+ or 11, 64-bit. The files are not code-signed yet, so SmartScreen may ask you to confirm (*More info → Run anyway*).

## How it captures without a driver

Windows ships with Packet Monitor (`pktmon`). AgKalkan starts it and reads its packets in real time through its own ETW session. If Npcap is installed it is used instead, and a raw socket is the last fallback. Only the small capture process runs elevated; the interface does not. Capture files are standard pcapng and open in Wireshark.

Before every release the installer is tested automatically on clean Windows Server 2022 and 2025 machines without Npcap: install, live capture, LAN scan, interface and uninstall ([script](packaging/test_installed.ps1)). Windows 10 has no automated test yet.

## Under the hood

C++17 and Qt 6. The pcap/pcapng reader, protocol decoder and detection engine are written from scratch without libpcap and tested with AddressSanitizer and UndefinedBehaviorSanitizer.

## Notes

Use AgKalkan only on networks you own or are allowed to monitor. I built this project with AI assistance to gain experience in network security.

MIT licensed ([LICENSE](LICENSE)); see [THIRD_PARTY.md](THIRD_PARTY.md) for bundled components.
