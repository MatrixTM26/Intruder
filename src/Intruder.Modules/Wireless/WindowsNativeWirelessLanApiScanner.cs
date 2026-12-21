using System.Runtime.InteropServices;
using Intruder.Core.Models;

namespace Intruder.Modules.Wireless;

public sealed class WindowsNativeWirelessLanApiScanner
{
    private const int WlanApiClientVersionTwo = 2;

    [DllImport("wlanapi.dll")]
    private static extern int WlanOpenHandle(
        uint clientVersion, IntPtr reservedPointer, out uint negotiatedVersion, out IntPtr clientHandle);

    [DllImport("wlanapi.dll")]
    private static extern int WlanCloseHandle(IntPtr clientHandle, IntPtr reservedPointer);

    [DllImport("wlanapi.dll")]
    private static extern int WlanEnumInterfaces(IntPtr clientHandle, IntPtr reservedPointer, out IntPtr interfaceListPointer);

    [DllImport("wlanapi.dll")]
    private static extern int WlanScan(
        IntPtr clientHandle,
        ref Guid interfaceGuid,
        IntPtr dot11SsidPointer,
        IntPtr ieDataPointer,
        IntPtr reservedPointer);

    [DllImport("wlanapi.dll")]
    private static extern int WlanGetNetworkBssList(
        IntPtr clientHandle,
        ref Guid interfaceGuid,
        IntPtr reservedBssidPointer,
        uint dot11BssType,
        [MarshalAs(UnmanagedType.Bool)] bool securityEnabled,
        IntPtr reservedPointer,
        out IntPtr wlanBssListPointer);

    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr memoryPointer);

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanInterfaceInfoListHeader
    {
        public uint NumberOfItems;
        public uint CurrentIndex;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfo
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string InterfaceDescription;
        public uint InterfaceState;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanBssListHeader
    {
        public uint TotalSize;
        public uint NumberOfItems;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dot11Ssid
    {
        public uint SsidLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] SsidBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanRateSet
    {
        public uint RateSetLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 126)]
        public ushort[] Rates;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanBssEntry
    {
        public Dot11Ssid Ssid;
        public uint PhyId;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 6)]
        public byte[] BssidBytes;
        public uint BssType;
        public uint PhyType;
        public int Rssi;
        public uint LinkQuality;
        public byte InRegulatoryDomain;
        public ushort BeaconPeriod;
        public ulong Timestamp;
        public ulong HostTimestamp;
        public ushort CapabilityInformation;
        public uint ChannelCenterFrequency;
        public WlanRateSet RateSet;
        public uint InformationElementOffset;
        public uint InformationElementSize;
    }

    public IReadOnlyList<WirelessAccessPointRecord> ScanForAccessPoints(TimeSpan scanSettleDelay)
    {
        var openHandleResult = WlanOpenHandle(WlanApiClientVersionTwo, IntPtr.Zero, out _, out var clientHandle);
        if (openHandleResult != 0)
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        try
        {
            var enumerateResult = WlanEnumInterfaces(clientHandle, IntPtr.Zero, out var interfaceListPointer);
            if (enumerateResult != 0)
            {
                return Array.Empty<WirelessAccessPointRecord>();
            }

            try
            {
                var interfaceListHeader = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(interfaceListPointer);
                if (interfaceListHeader.NumberOfItems == 0)
                {
                    return Array.Empty<WirelessAccessPointRecord>();
                }

                var firstInterfaceEntryOffset = IntPtr.Size == 8 ? 8 : 8;
                var firstInterfaceEntryPointer = IntPtr.Add(interfaceListPointer, firstInterfaceEntryOffset);
                var firstInterfaceInfo = Marshal.PtrToStructure<WlanInterfaceInfo>(firstInterfaceEntryPointer);
                var interfaceGuid = firstInterfaceInfo.InterfaceGuid;

                WlanScan(clientHandle, ref interfaceGuid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                Thread.Sleep(scanSettleDelay);

                var bssListResult = WlanGetNetworkBssList(
                    clientHandle, ref interfaceGuid, IntPtr.Zero, 3, false, IntPtr.Zero, out var bssListPointer);

                if (bssListResult != 0)
                {
                    return Array.Empty<WirelessAccessPointRecord>();
                }

                try
                {
                    return ParseBssList(bssListPointer);
                }
                finally
                {
                    WlanFreeMemory(bssListPointer);
                }
            }
            finally
            {
                WlanFreeMemory(interfaceListPointer);
            }
        }
        finally
        {
            WlanCloseHandle(clientHandle, IntPtr.Zero);
        }
    }

    private static List<WirelessAccessPointRecord> ParseBssList(IntPtr bssListPointer)
    {
        var accessPointRecordList = new List<WirelessAccessPointRecord>();
        var bssListHeader = Marshal.PtrToStructure<WlanBssListHeader>(bssListPointer);

        var bssEntrySize = Marshal.SizeOf<WlanBssEntry>();
        var firstEntryPointer = IntPtr.Add(bssListPointer, Marshal.SizeOf<WlanBssListHeader>());

        for (var entryIndex = 0; entryIndex < bssListHeader.NumberOfItems; entryIndex++)
        {
            var currentEntryPointer = IntPtr.Add(firstEntryPointer, entryIndex * bssEntrySize);
            var bssEntry = Marshal.PtrToStructure<WlanBssEntry>(currentEntryPointer);

            var serviceSetIdentifier = DecodeSsid(bssEntry.Ssid);
            var basicServiceSetIdentifier = string.Join(":", bssEntry.BssidBytes.Select(b => b.ToString("X2")));
            var signalStrengthPercentage = ConvertRssiToPercentage(bssEntry.Rssi);
            var isPrivacyEnabled = (bssEntry.CapabilityInformation & 0x0010) != 0;
            var channelNumber = ConvertFrequencyKiloHertzToChannelNumber(bssEntry.ChannelCenterFrequency);

            accessPointRecordList.Add(new WirelessAccessPointRecord
            {
                ServiceSetIdentifier = string.IsNullOrWhiteSpace(serviceSetIdentifier) ? "HiddenNetwork" : serviceSetIdentifier,
                BasicServiceSetIdentifier = basicServiceSetIdentifier,
                SignalStrengthPercentage = signalStrengthPercentage,
                SecurityProtocolDescription = isPrivacyEnabled ? "Encrypted" : "Open",
                ChannelNumber = channelNumber
            });
        }

        return accessPointRecordList;
    }

    private static string DecodeSsid(Dot11Ssid ssid)
    {
        var effectiveLength = Math.Min((int)ssid.SsidLength, ssid.SsidBytes.Length);
        return effectiveLength > 0
            ? System.Text.Encoding.UTF8.GetString(ssid.SsidBytes, 0, effectiveLength)
            : string.Empty;
    }

    private static int ConvertRssiToPercentage(int rssiInDecibelMilliwatts)
    {
        if (rssiInDecibelMilliwatts <= -100)
        {
            return 0;
        }

        if (rssiInDecibelMilliwatts >= -50)
        {
            return 100;
        }

        return 2 * (rssiInDecibelMilliwatts + 100);
    }

    private static int ConvertFrequencyKiloHertzToChannelNumber(uint channelCenterFrequencyKiloHertz)
    {
        var frequencyMegaHertz = channelCenterFrequencyKiloHertz / 1000;

        if (frequencyMegaHertz >= 2412 && frequencyMegaHertz <= 2484)
        {
            return (int)((frequencyMegaHertz - 2412) / 5) + 1;
        }

        if (frequencyMegaHertz >= 5000)
        {
            return (int)((frequencyMegaHertz - 5000) / 5);
        }

        return 0;
    }
}
