#!/bin/bash
set -e

echo "Installing .NET SDK 8 for INTRUDER (Linux)"
echo "No other packages are required - all scanning is done by INTRUDER's own code."

wget https://dot.net/v1/dotnet-install.sh -O /tmp/dotnet-install.sh
chmod +x /tmp/dotnet-install.sh
/tmp/dotnet-install.sh --channel 8.0

echo 'export PATH="$HOME/.dotnet:$PATH"' >> ~/.bashrc
export PATH="$HOME/.dotnet:$PATH"

echo "Done. Verify with: dotnet --version"
echo ""
echo "Note: wifi-scan on Linux triggers an active scan via a raw netlink (nl80211) socket."
echo "Triggering a scan requires CAP_NET_ADMIN (run with sudo, or: sudo setcap cap_net_admin+ep \$(which dotnet))."
echo "Without that capability, INTRUDER will still read any scan results the OS already has cached."
