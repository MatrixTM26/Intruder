using System.Text;
using System.Text.Json;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Core.Services;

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

    public string RenderPlainTextSummary(EngagementReportDocument engagementReportDocument)
    {
        var summaryBuilder = new StringBuilder();
        summaryBuilder.AppendLine($"NetPenToolkit Engagement Report - {engagementReportDocument.GeneratedAtTimestamp:u}");
        summaryBuilder.AppendLine(new string('=', 60));

        summaryBuilder.AppendLine($"Open Ports Discovered: {engagementReportDocument.PortScanResultRecordList.Count(r => r.AvailabilityStatus == PortAvailabilityStatus.Open)}");
        summaryBuilder.AppendLine($"Service Banners Captured: {engagementReportDocument.ServiceBannerInformationList.Count}");
        summaryBuilder.AppendLine($"Successful Credential Attempts: {engagementReportDocument.SuccessfulCredentialAttemptResultList.Count}");
        summaryBuilder.AppendLine($"Wireless Access Points Found: {engagementReportDocument.WirelessAccessPointRecordList.Count}");
        summaryBuilder.AppendLine($"Local Area Network Hosts Found: {engagementReportDocument.LocalAreaNetworkHostRecordList.Count}");
        summaryBuilder.AppendLine($"Directory Entries Enumerated: {engagementReportDocument.DirectoryEntryRecordList.Count}");

        return summaryBuilder.ToString();
    }
}
