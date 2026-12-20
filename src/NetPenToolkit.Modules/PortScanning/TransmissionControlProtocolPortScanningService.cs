using System.Diagnostics;
using System.Net.Sockets;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.PortScanning;

public sealed class TransmissionControlProtocolPortScanningService
{
    private readonly int _maximumConcurrentConnectionAttempts;

    public TransmissionControlProtocolPortScanningService(int maximumConcurrentConnectionAttempts = 100)
    {
        _maximumConcurrentConnectionAttempts = Math.Max(1, maximumConcurrentConnectionAttempts);
    }

    public async Task<IReadOnlyList<ScanResultRecord>> ScanPortRangeAsync(
        string hostNameOrAddress,
        int startingPortNumber,
        int endingPortNumber,
        TimeSpan perPortTimeout,
        CancellationToken cancellationToken)
    {
        using var concurrencyThrottle = new SemaphoreSlim(_maximumConcurrentConnectionAttempts);
        var scanResultRecordList = new List<ScanResultRecord>();
        var scanTaskList = new List<Task>();
        var resultListLock = new object();

        for (var currentPortNumber = startingPortNumber; currentPortNumber <= endingPortNumber; currentPortNumber++)
        {
            await concurrencyThrottle.WaitAsync(cancellationToken);
            var capturedPortNumber = currentPortNumber;

            var scanTask = Task.Run(async () =>
            {
                try
                {
                    var portScanResult = await ScanSinglePortAsync(hostNameOrAddress, capturedPortNumber, perPortTimeout, cancellationToken);
                    lock (resultListLock)
                    {
                        scanResultRecordList.Add(portScanResult);
                    }
                }
                finally
                {
                    concurrencyThrottle.Release();
                }
            }, cancellationToken);

            scanTaskList.Add(scanTask);
        }

        await Task.WhenAll(scanTaskList);

        return scanResultRecordList
            .OrderBy(record => record.PortNumber)
            .ToList();
    }

    public async Task<ScanResultRecord> ScanSinglePortAsync(
        string hostNameOrAddress,
        int portNumber,
        TimeSpan connectionTimeout,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        using var tcpClient = new TcpClient();

        try
        {
            using var timeoutCancellationTokenSource = new CancellationTokenSource(connectionTimeout);
            using var linkedCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timeoutCancellationTokenSource.Token);

            await tcpClient.ConnectAsync(hostNameOrAddress, portNumber, linkedCancellationTokenSource.Token);

            stopwatch.Stop();

            return new ScanResultRecord
            {
                HostNameOrAddress = hostNameOrAddress,
                PortNumber = portNumber,
                AvailabilityStatus = PortAvailabilityStatus.Open,
                DetectedServiceName = WellKnownPortNameResolver.ResolveServiceName(portNumber),
                ResponseLatency = stopwatch.Elapsed
            };
        }
        catch (OperationCanceledException)
        {
            return new ScanResultRecord
            {
                HostNameOrAddress = hostNameOrAddress,
                PortNumber = portNumber,
                AvailabilityStatus = PortAvailabilityStatus.Filtered,
                ResponseLatency = stopwatch.Elapsed
            };
        }
        catch (SocketException)
        {
            return new ScanResultRecord
            {
                HostNameOrAddress = hostNameOrAddress,
                PortNumber = portNumber,
                AvailabilityStatus = PortAvailabilityStatus.Closed,
                ResponseLatency = stopwatch.Elapsed
            };
        }
    }
}

public static class WellKnownPortNameResolver
{
    private static readonly IReadOnlyDictionary<int, string> ServiceNameByPortNumber = new Dictionary<int, string>
    {
        [21] = "FileTransferProtocol",
        [22] = "SecureShell",
        [23] = "Telnet",
        [25] = "SimpleMailTransferProtocol",
        [53] = "DomainNameSystem",
        [80] = "HyperTextTransferProtocol",
        [110] = "PostOfficeProtocolVersionThree",
        [139] = "NetBiosSessionService",
        [143] = "InternetMessageAccessProtocol",
        [389] = "LightweightDirectoryAccessProtocol",
        [443] = "HyperTextTransferProtocolSecure",
        [445] = "ServerMessageBlock",
        [636] = "LightweightDirectoryAccessProtocolSecure",
        [1723] = "PointToPointTunnelingProtocol",
        [3306] = "MySqlDatabase",
        [3389] = "RemoteDesktopProtocol",
        [5432] = "PostgreSqlDatabase",
        [5900] = "VirtualNetworkComputing"
    };

    public static string ResolveServiceName(int portNumber)
    {
        return ServiceNameByPortNumber.TryGetValue(portNumber, out var resolvedServiceName)
            ? resolvedServiceName
            : "Unknown";
    }
}
