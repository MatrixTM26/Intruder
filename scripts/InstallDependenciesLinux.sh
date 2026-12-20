#!/bin/bash
set -e

echo "Installing .NET SDK 8 and network utilities for NetPenToolkit (Linux)"

if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y wget apt-transport-https software-properties-common \
        network-manager wireless-tools iproute2 iputils-ping

    wget https://dot.net/v1/dotnet-install.sh -O /tmp/dotnet-install.sh
    chmod +x /tmp/dotnet-install.sh
    /tmp/dotnet-install.sh --channel 8.0
    echo 'export PATH="$HOME/.dotnet:$PATH"' >> ~/.bashrc
    export PATH="$HOME/.dotnet:$PATH"
elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm dotnet-sdk networkmanager wireless_tools iproute2 iputils
elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y dotnet-sdk-8.0 NetworkManager wireless-tools iproute iputils
else
    echo "Unsupported package manager. Install .NET SDK 8 manually: https://dotnet.microsoft.com/download"
    exit 1
fi

echo "Done. Verify with: dotnet --version"
