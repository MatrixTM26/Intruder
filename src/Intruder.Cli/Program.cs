using Intruder.Cli;
using Intruder.Core.Models;
using Intruder.Core.Services;
using Intruder.Modules.DirectoryServices;
using Intruder.Modules.FileTransferProtocol;
using Intruder.Modules.PortScanning;
using Intruder.Modules.RealTimeTransportControl;
using Intruder.Modules.RemoteDesktopProtocol;
using Intruder.Modules.SecureShell;
using Intruder.Modules.ServiceFingerprinting;
using Intruder.Modules.Wireless;
using Intruder.Modules.WiredDiscovery;

PrintBannerText();

var parsedArguments = CommandLineArgumentParser.Parse(args);
if (parsedArguments is null)
{
    PrintUsageText();
    return 1;
}

using var cancellationTokenSource = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArguments) =>
{
    eventArguments.Cancel = true;
    cancellationTokenSource.Cancel();
};

var engagementReportDocument = new EngagementReportDocument();

switch (parsedArguments.CommandName)
{
    case "port-scan":
        await RunPortScanCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "banner-grab":
        await RunBannerGrabCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "wifi-scan":
        await RunWirelessScanCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "lan-discover":
        await RunLocalAreaNetworkDiscoveryCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "ssh-audit":
        await RunCredentialAuditCommandAsync(
            parsedArguments,
            new SecureShellAuthenticationTestingModule(),
            engagementReportDocument,
            cancellationTokenSource.Token);
        break;

    case "ftp-audit":
        await RunCredentialAuditCommandAsync(
            parsedArguments,
            new FileTransferProtocolAuthenticationTestingModule(),
            engagementReportDocument,
            cancellationTokenSource.Token);
        break;

    case "ldap-audit":
        await RunCredentialAuditCommandAsync(
            parsedArguments,
            new LightweightDirectoryAccessProtocolEnumerationModule(),
            engagementReportDocument,
            cancellationTokenSource.Token);
        break;

    case "ldap-enumerate":
        await RunLightweightDirectoryAccessProtocolEnumerationCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "rdp-probe":
        await RunRemoteDesktopProtocolProbeCommandAsync(parsedArguments, engagementReportDocument, cancellationTokenSource.Token);
        break;

    case "rtcp-monitor":
        await RunRealTimeTransportControlProtocolMonitorCommandAsync(parsedArguments, cancellationTokenSource.Token);
        break;

    default:
        PrintUsageText();
        return 1;
}

if (!string.IsNullOrWhiteSpace(parsedArguments.OutputReportFilePath))
{
    var reportGenerationService = new ReportGenerationService();
    await reportGenerationService.WriteJsonReportAsync(engagementReportDocument, parsedArguments.OutputReportFilePath, cancellationTokenSource.Token);
    Console.WriteLine($"\nJSON report written to {parsedArguments.OutputReportFilePath}");
}

return 0;

static void PrintBannerText()
{
    Console.WriteLine("INTRUDER");
    Console.WriteLine("Infrastructure Network Testing, Reconnaissance & Utility for Discovery, Enumeration and Reporting");
    Console.WriteLine("Runs entirely on its own code - no external scanning binaries are invoked.");
    Console.WriteLine("For use only against systems you are authorized to test.\n");
}

static void PrintUsageText()
{
    Console.WriteLine("Usage: INTRUDER <command> [options]");
    Console.WriteLine();
    Console.WriteLine("Commands:");
    Console.WriteLine("  port-scan      --target <host> --start-port <n> --end-port <n>");
    Console.WriteLine("  banner-grab    --target <host> --port <n>");
    Console.WriteLine("  wifi-scan      [--interface <name>]");
    Console.WriteLine("  lan-discover   --subnet <192.168.1.0>");
    Console.WriteLine("  ssh-audit      --target <host> [--port 22] --user-list <path> --password-list <path>");
    Console.WriteLine("  ftp-audit      --target <host> [--port 21] --user-list <path> --password-list <path>");
    Console.WriteLine("  ldap-audit     --target <host> [--port 389] --user-list <path> --password-list <path>");
    Console.WriteLine("  ldap-enumerate --target <host> [--port 389] --base-dn <dn> --filter <filter>");
    Console.WriteLine("  rdp-probe      --target <host> [--port 3389]");
    Console.WriteLine("  rtcp-monitor   --port <n>");
    Console.WriteLine();
    Console.WriteLine("Common options: --output <report.json>");
}

static NetworkTargetDefinition BuildTargetDefinition(ParsedCommandLineArguments parsedArguments, int defaultPortNumber)
{
    return new NetworkTargetDefinition
    {
        HostNameOrAddress = parsedArguments.TargetHostNameOrAddress ?? throw new InvalidOperationException("--target is required"),
        PortNumber = parsedArguments.PortNumber ?? defaultPortNumber,
        InterfaceName = parsedArguments.InterfaceName
    };
}

static async Task RunPortScanCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var targetHostNameOrAddress = parsedArguments.TargetHostNameOrAddress ?? throw new InvalidOperationException("--target is required");
    var startingPortNumber = parsedArguments.StartingPortNumber ?? 1;
    var endingPortNumber = parsedArguments.EndingPortNumber ?? 1024;

    Console.WriteLine($"Scanning {targetHostNameOrAddress} ports {startingPortNumber}-{endingPortNumber}...\n");

    var portScanningService = new TransmissionControlProtocolPortScanningService();
    var scanResultRecordList = await portScanningService.ScanPortRangeAsync(
        targetHostNameOrAddress, startingPortNumber, endingPortNumber, TimeSpan.FromSeconds(2), cancellationToken);

    foreach (var scanResultRecord in scanResultRecordList.Where(record => record.AvailabilityStatus == PortAvailabilityStatus.Open))
    {
        Console.WriteLine($"  OPEN  {scanResultRecord.PortNumber,-6} {scanResultRecord.DetectedServiceName}");
    }

    engagementReportDocument.PortScanResultRecordList.AddRange(scanResultRecordList);
}

static async Task RunBannerGrabCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var targetDefinition = BuildTargetDefinition(parsedArguments, 80);
    var serviceBannerGrabbingService = new ServiceBannerGrabbingService();

    var serviceBannerInformation = await serviceBannerGrabbingService.CaptureBannerAsync(
        targetDefinition.HostNameOrAddress, targetDefinition.PortNumber, targetDefinition.ConnectionTimeout, cancellationToken);

    Console.WriteLine($"Banner: {serviceBannerInformation.RawBannerText ?? "(no banner received)"}");
    Console.WriteLine($"Inferred Product: {serviceBannerInformation.InferredProductName ?? "unknown"}");
    Console.WriteLine($"Inferred Version: {serviceBannerInformation.InferredVersionText ?? "unknown"}");

    engagementReportDocument.ServiceBannerInformationList.Add(serviceBannerInformation);
}

static async Task RunWirelessScanCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var wirelessNetworkScanningService = new WirelessNetworkScanningService();
    var accessPointRecordList = await wirelessNetworkScanningService.ScanForAccessPointsAsync(parsedArguments.InterfaceName, cancellationToken);

    if (accessPointRecordList.Count == 0)
    {
        Console.WriteLine("No access points returned. On Linux/Termux this scan requires CAP_NET_ADMIN (root, or a capability grant) to trigger an active scan; it will still read a passive/cached scan if the OS already holds one.");
    }

    foreach (var accessPointRecord in accessPointRecordList)
    {
        Console.WriteLine($"  {accessPointRecord.ServiceSetIdentifier,-24} {accessPointRecord.BasicServiceSetIdentifier,-18} Signal={accessPointRecord.SignalStrengthPercentage,3}% Security={accessPointRecord.SecurityProtocolDescription} Channel={accessPointRecord.ChannelNumber}");
    }

    engagementReportDocument.WirelessAccessPointRecordList.AddRange(accessPointRecordList);
}

static async Task RunLocalAreaNetworkDiscoveryCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var subnetBaseAddress = parsedArguments.SubnetBaseAddress ?? throw new InvalidOperationException("--subnet is required");

    Console.WriteLine($"Discovering hosts on {subnetBaseAddress}.0/24...\n");

    var localAreaNetworkDiscoveryService = new LocalAreaNetworkDiscoveryService();
    var discoveredHostRecordList = await localAreaNetworkDiscoveryService.DiscoverHostsOnSubnetAsync(
        subnetBaseAddress, 254, TimeSpan.FromMilliseconds(500), cancellationToken);

    foreach (var hostRecord in discoveredHostRecordList)
    {
        Console.WriteLine($"  {hostRecord.InternetProtocolAddress,-16} {hostRecord.MediaAccessControlAddress ?? "",-18} {hostRecord.ResolvedHostName} {hostRecord.InferredVendorName}");
    }

    engagementReportDocument.LocalAreaNetworkHostRecordList.AddRange(discoveredHostRecordList);
}

static async Task RunCredentialAuditCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    Intruder.Core.Abstractions.ICredentialTestableProtocolModule credentialTestableProtocolModule,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var targetDefinition = BuildTargetDefinition(parsedArguments, credentialTestableProtocolModule.DefaultPortNumber);

    var userNameWordListFilePath = parsedArguments.UserNameWordListFilePath ?? throw new InvalidOperationException("--user-list is required");
    var passwordWordListFilePath = parsedArguments.PasswordWordListFilePath ?? throw new InvalidOperationException("--password-list is required");

    Console.WriteLine($"Capturing service banner for {targetDefinition.HostNameOrAddress}:{targetDefinition.PortNumber}...");
    var serviceBannerInformation = await credentialTestableProtocolModule.CaptureServiceBannerAsync(targetDefinition, cancellationToken);
    Console.WriteLine($"  Banner: {serviceBannerInformation.RawBannerText ?? "(none)"}\n");
    engagementReportDocument.ServiceBannerInformationList.Add(serviceBannerInformation);

    Console.WriteLine($"Running credential dictionary attack against {credentialTestableProtocolModule.ProtocolName}...\n");

    var credentialDictionaryProvider = new FileBasedCredentialDictionaryProvider(userNameWordListFilePath, passwordWordListFilePath);
    var credentialDictionaryAttackEngine = new CredentialDictionaryAttackEngine(credentialDictionaryProvider, maximumConcurrentAttempts: 4);

    var attemptCount = 0;
    var successfulAttemptResult = await credentialDictionaryAttackEngine.ExecuteAsync(
        credentialTestableProtocolModule,
        targetDefinition,
        attemptResult =>
        {
            attemptCount++;
            if (attemptResult.WasAuthenticationSuccessful)
            {
                Console.WriteLine($"  SUCCESS  {attemptResult.AttemptedUserName}:{attemptResult.AttemptedPassword}");
            }
        },
        cancellationToken);

    Console.WriteLine($"\nAttempts made: {attemptCount}");

    if (successfulAttemptResult is not null)
    {
        engagementReportDocument.SuccessfulCredentialAttemptResultList.Add(successfulAttemptResult);
        Console.WriteLine($"Valid credentials found: {successfulAttemptResult.AttemptedUserName}:{successfulAttemptResult.AttemptedPassword}");
    }
    else
    {
        Console.WriteLine("No valid credentials found in the supplied word lists.");
    }
}

static async Task RunLightweightDirectoryAccessProtocolEnumerationCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var lightweightDirectoryAccessProtocolEnumerationModule = new LightweightDirectoryAccessProtocolEnumerationModule();
    var targetDefinition = BuildTargetDefinition(parsedArguments, lightweightDirectoryAccessProtocolEnumerationModule.DefaultPortNumber);

    var baseDistinguishedName = parsedArguments.BaseDistinguishedName ?? string.Empty;
    var searchFilterText = parsedArguments.SearchFilterText ?? "(objectClass=*)";

    Console.WriteLine($"Enumerating {targetDefinition.HostNameOrAddress}:{targetDefinition.PortNumber} base='{baseDistinguishedName}' filter='{searchFilterText}'...\n");

    var directoryEntryRecordList = await lightweightDirectoryAccessProtocolEnumerationModule.EnumerateDirectoryEntriesAsync(
        targetDefinition, baseDistinguishedName, searchFilterText, bindUserName: null, bindPassword: null, cancellationToken);

    foreach (var directoryEntryRecord in directoryEntryRecordList)
    {
        Console.WriteLine($"  {directoryEntryRecord.DistinguishedName}");
    }

    Console.WriteLine($"\nEntries found: {directoryEntryRecordList.Count}");

    engagementReportDocument.DirectoryEntryRecordList.AddRange(directoryEntryRecordList);
}

static async Task RunRemoteDesktopProtocolProbeCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    EngagementReportDocument engagementReportDocument,
    CancellationToken cancellationToken)
{
    var remoteDesktopProtocolReconnaissanceModule = new RemoteDesktopProtocolReconnaissanceModule();
    var targetDefinition = BuildTargetDefinition(parsedArguments, remoteDesktopProtocolReconnaissanceModule.DefaultPortNumber);

    var serviceBannerInformation = await remoteDesktopProtocolReconnaissanceModule.CaptureServiceBannerAsync(targetDefinition, cancellationToken);

    Console.WriteLine($"Result: {serviceBannerInformation.RawBannerText ?? "No response (port closed or filtered)"}");

    engagementReportDocument.ServiceBannerInformationList.Add(serviceBannerInformation);
}

static async Task RunRealTimeTransportControlProtocolMonitorCommandAsync(
    ParsedCommandLineArguments parsedArguments,
    CancellationToken cancellationToken)
{
    var listeningPortNumber = parsedArguments.PortNumber ?? 5005;

    Console.WriteLine($"Listening for RTCP packets on UDP port {listeningPortNumber} for 30 seconds...\n");

    var realTimeTransportControlProtocolMonitoringModule = new RealTimeTransportControlProtocolMonitoringModule();
    var capturedReportList = await realTimeTransportControlProtocolMonitoringModule.CaptureReportsAsync(
        listeningPortNumber, TimeSpan.FromSeconds(30), cancellationToken);

    foreach (var report in capturedReportList)
    {
        Console.WriteLine($"  {report.SourceInternetProtocolAddress}:{report.SourcePortNumber}  {report.PacketType}  Ssrc={report.SynchronizationSourceIdentifier}");
    }

    Console.WriteLine($"\nPackets captured: {capturedReportList.Count}");
}
