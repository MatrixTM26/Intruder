namespace NetPenToolkit.Core.Models;

public sealed class WirelessAccessPointRecord
{
    public required string ServiceSetIdentifier { get; init; }

    public string? BasicServiceSetIdentifier { get; init; }

    public int SignalStrengthPercentage { get; init; }

    public string? SecurityProtocolDescription { get; init; }

    public int ChannelNumber { get; init; }
}
