using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using Intruder.Core.Models;

namespace Intruder.Modules.WiredDiscovery;

public sealed class LocalAreaNetworkDiscoveryService
{
    public async Task<IReadOnlyList<LocalAreaNetworkHostRecord>> DiscoverHostsOnSubnetAsync(
        string subnetBaseAddress,
        int hostCountToProbe,
        TimeSpan perHostTimeout,
        CancellationToken cancellationToken)
    {
        var pingSweepTaskList = new List<Task<bool>>();
        var subnetAddressPrefix = GetSubnetAddressPrefix(subnetBaseAddress);

        for (var hostOctetValue = 1; hostOctetValue <= hostCountToProbe; hostOctetValue++)
        {
            var candidateAddress = $"{subnetAddressPrefix}.{hostOctetValue}";
            pingSweepTaskList.Add(ProbeSingleHostAsync(candidateAddress, perHostTimeout, cancellationToken));
        }

        await Task.WhenAll(pingSweepTaskList);

        var discoveredHostRecordList = new List<LocalAreaNetworkHostRecord>();
        var macAddressByIpAddress = ReadNeighborTable();

        for (var hostOctetValue = 1; hostOctetValue <= hostCountToProbe; hostOctetValue++)
        {
            if (!pingSweepTaskList[hostOctetValue - 1].Result)
            {
                continue;
            }

            var candidateAddress = $"{subnetAddressPrefix}.{hostOctetValue}";
            string? resolvedHostName = null;

            try
            {
                var hostEntry = await Dns.GetHostEntryAsync(candidateAddress, cancellationToken);
                resolvedHostName = hostEntry.HostName;
            }
            catch (SocketException)
            {
            }

            macAddressByIpAddress.TryGetValue(candidateAddress, out var mediaAccessControlAddress);

            discoveredHostRecordList.Add(new LocalAreaNetworkHostRecord
            {
                InternetProtocolAddress = candidateAddress,
                MediaAccessControlAddress = mediaAccessControlAddress,
                ResolvedHostName = resolvedHostName,
                InferredVendorName = mediaAccessControlAddress is not null
                    ? OrganizationallyUniqueIdentifierResolver.ResolveVendorName(mediaAccessControlAddress)
                    : null
            });
        }

        return discoveredHostRecordList;
    }

    private static Dictionary<string, string> ReadNeighborTable()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return new WindowsNativeIpHelperNeighborTableReader().ReadMacAddressByIpAddress();
        }

        return new LinuxProcNetArpNeighborTableReader().ReadMacAddressByIpAddress();
    }

    private static string GetSubnetAddressPrefix(string subnetBaseAddress)
    {
        var addressSegmentArray = subnetBaseAddress.Split('.');
        return string.Join('.', addressSegmentArray.Take(3));
    }

    private static async Task<bool> ProbeSingleHostAsync(
        string candidateAddress,
        TimeSpan perHostTimeout,
        CancellationToken cancellationToken)
    {
        try
        {
            using var ping = new Ping();
            var pingReply = await ping.SendPingAsync(candidateAddress, (int)perHostTimeout.TotalMilliseconds);
            return pingReply.Status == IPStatus.Success;
        }
        catch (PingException)
        {
            return false;
        }
    }
}

public static class OrganizationallyUniqueIdentifierResolver
{
    private static readonly IReadOnlyDictionary<string, string> VendorNameByOrganizationallyUniqueIdentifier = new Dictionary<string, string>
    {
        ["00:1A:11"] = "GoogleIncorporated",
        ["3C:5A:B4"] = "GoogleIncorporated",
        ["B8:27:EB"] = "RaspberryPiFoundation",
        ["DC:A6:32"] = "RaspberryPiFoundation",
        ["00:50:56"] = "VmWareIncorporated",
        ["00:0C:29"] = "VmWareIncorporated",
        ["F0:18:98"] = "AppleIncorporated",
        ["A4:83:E7"] = "AppleIncorporated"
    };

    public static string? ResolveVendorName(string mediaAccessControlAddress)
    {
        if (mediaAccessControlAddress.Length < 8)
        {
            return null;
        }

        var organizationallyUniqueIdentifier = mediaAccessControlAddress[..8].ToUpperInvariant();
        return VendorNameByOrganizationallyUniqueIdentifier.TryGetValue(organizationallyUniqueIdentifier, out var vendorName)
            ? vendorName
            : null;
    }
}
