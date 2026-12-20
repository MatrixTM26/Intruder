#!/data/data/com.termux/files/usr/bin/bash
set -e

echo "Installing dependencies for NetPenToolkit (Termux)"

pkg update -y
pkg install -y dotnet6 termux-api iproute2 net-tools

echo "Note: Termux's dotnet package tracks whichever .NET version is current in the repo."
echo "If 'dotnet8' is available in your repo, prefer it: pkg install dotnet8"
echo ""
echo "Grant Termux:API and location permissions so termux-wifi-scaninfo can scan networks:"
echo "  pkg install termux-api"
echo "  termux-setup-storage"
echo ""
echo "Done. Verify with: dotnet --version"
