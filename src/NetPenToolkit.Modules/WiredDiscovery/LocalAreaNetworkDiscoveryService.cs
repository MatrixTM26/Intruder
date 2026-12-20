using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.WiredDiscovery;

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
        var addressResolutionProtocolTableText = await RunShellCommandAndCaptureOutputAsync(cancellationToken);
        var macAddressByIpAddress = ParseAddressResolutionProtocolTable(addressResolutionProtocolTableText);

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

    private static async Task<string> RunShellCommandAndCaptureOutputAsync(CancellationToken cancellationToken)
    {
        var fileName = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "arp" : "ip";
        var arguments = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "-a" : "neigh show";

        try
        {
            var processStartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(processStartInfo);
            if (process is null)
            {
                return string.Empty;
            }

            var outputText = await process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken);
            return outputText;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or IOException)
        {
            return string.Empty;
        }
    }

    private static Dictionary<string, string> ParseAddressResolutionProtocolTable(string tableText)
    {
        var macAddressByIpAddress = new Dictionary<string, string>();
        var entryPattern = new Regex(@"(?<Address>\d+\.\d+\.\d+\.\d+).{0,40}?(?<MacAddress>([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})");

        foreach (Match matchResult in entryPattern.Matches(tableText))
        {
            macAddressByIpAddress[matchResult.Groups["Address"].Value] = matchResult.Groups["MacAddress"].Value.Replace('-', ':').ToUpperInvariant();
        }

        return macAddressByIpAddress;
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
