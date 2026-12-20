namespace NetPenToolkit.Core.Models;

public enum PortAvailabilityStatus
{
    Open,
    Closed,
    Filtered
}

public sealed class ScanResultRecord
{
    public required string HostNameOrAddress { get; init; }

    public required int PortNumber { get; init; }

    public required PortAvailabilityStatus AvailabilityStatus { get; init; }

    public string? DetectedServiceName { get; init; }

    public TimeSpan ResponseLatency { get; init; }
}
