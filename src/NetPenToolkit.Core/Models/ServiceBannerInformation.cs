namespace NetPenToolkit.Core.Models;

public sealed class ServiceBannerInformation
{
    public required string HostNameOrAddress { get; init; }

    public required int PortNumber { get; init; }

    public string? RawBannerText { get; init; }

    public string? InferredProductName { get; init; }

    public string? InferredVersionText { get; init; }
}
