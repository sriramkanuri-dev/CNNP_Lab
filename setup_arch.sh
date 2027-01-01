#!/usr/bin/env bash
set -euo pipefail
[[ -r /etc/arch-release ]] || { echo 'Arch/CachyOS required'; exit 1; }
# Full upgrade avoids Arch partial-upgrade incompatibility. User confirmation retained.
sudo pacman -Syu --needed python iproute2 iputils ethtool tcpdump wireshark-cli wireshark-qt iperf3 openssl nftables gcc grim chromium dnsmasq dhcp dhclient
# ISC DHCP is EOL; package availability varies. Never substitute silently.
if ! command -v dhcpd || ! command -v dhclient; then
  echo 'Skill 14 requires ISC dhcpd and dhclient. Check packages/approved AUR source; install both manually if unavailable in configured repositories.'
  exit 1
fi
