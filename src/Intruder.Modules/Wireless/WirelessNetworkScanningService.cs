using System.Runtime.InteropServices;
using Intruder.Core.Models;

namespace Intruder.Modules.Wireless;

public sealed class WirelessNetworkScanningService
{
    public Task<IReadOnlyList<WirelessAccessPointRecord>> ScanForAccessPointsAsync(
        string? interfaceName,
        CancellationToken cancellationToken)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            var windowsNativeScanner = new WindowsNativeWirelessLanApiScanner();
            return Task.FromResult(windowsNativeScanner.ScanForAccessPoints(TimeSpan.FromSeconds(4)));
        }

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
        {
            var linuxNativeScanner = new LinuxNativeNetLinkWirelessScanner();
            return Task.FromResult(linuxNativeScanner.ScanForAccessPoints(interfaceName, TimeSpan.FromSeconds(4)));
        }

        return Task.FromResult<IReadOnlyList<WirelessAccessPointRecord>>(Array.Empty<WirelessAccessPointRecord>());
    }
}
