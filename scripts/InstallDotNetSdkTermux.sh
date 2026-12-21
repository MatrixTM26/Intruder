#!/data/data/com.termux/files/usr/bin/bash
set -e

echo "Installing .NET SDK for INTRUDER (Termux)"
echo "No termux-api or other external package is required - all scanning is INTRUDER's own code."

pkg update -y
pkg install -y dotnet6

echo "If your Termux repo offers a newer dotnet8 package, prefer it: pkg install dotnet8"
echo ""
echo "Done. Verify with: dotnet --version"
echo ""
echo "Note: wifi-scan uses the same Linux kernel nl80211 netlink interface INTRUDER uses on desktop"
echo "Linux. Non-rooted Termux normally lacks CAP_NET_ADMIN, so an active scan trigger will likely"
echo "fail with a permission error; INTRUDER will still try to read whatever scan results the OS"
echo "already has cached. lan-discover, port-scan, banner-grab and the protocol audit commands do"
echo "not need elevated privileges and work normally."
