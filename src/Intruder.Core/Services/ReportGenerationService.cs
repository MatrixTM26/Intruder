using System.Text;
using System.Text.Json;
using Intruder.Core.Models;

namespace Intruder.Core.Services;

public sealed class EngagementReportDocument
{
    public DateTimeOffset GeneratedAtTimestamp { get; init; } = DateTimeOffset.UtcNow;

    public List<ScanResultRecord> PortScanResultRecordList { get; init; } = new();

    public List<ServiceBannerInformation> ServiceBannerInformationList { get; init; } = new();

    public List<CredentialAttemptResult> SuccessfulCredentialAttemptResultList { get; init; } = new();

    public List<WirelessAccessPointRecord> WirelessAccessPointRecordList { get; init; } = new();

    public List<LocalAreaNetworkHostRecord> LocalAreaNetworkHostRecordList { get; init; } = new();

    public List<DirectoryEntryRecord> DirectoryEntryRecordList { get; init; } = new();
}

public sealed class ReportGenerationService
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    public async Task WriteJsonReportAsync(
        EngagementReportDocument engagementReportDocument,
        string outputFilePath,
        CancellationToken cancellationToken)
    {
        var serializedReportText = JsonSerializer.Serialize(engagementReportDocument, SerializerOptions);
        await File.WriteAllTextAsync(outputFilePath, serializedReportText, Encoding.UTF8, cancellationToken);
    }
}
