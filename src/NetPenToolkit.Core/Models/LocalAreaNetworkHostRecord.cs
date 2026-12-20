namespace NetPenToolkit.Core.Models;

public sealed class LocalAreaNetworkHostRecord
{
    public required string InternetProtocolAddress { get; init; }

    public string? MediaAccessControlAddress { get; init; }

    public string? ResolvedHostName { get; init; }

    public string? InferredVendorName { get; init; }
}
