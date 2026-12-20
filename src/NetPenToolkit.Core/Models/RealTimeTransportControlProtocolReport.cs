namespace NetPenToolkit.Core.Models;

public enum RealTimeTransportControlProtocolPacketType
{
    SenderReport,
    ReceiverReport,
    SourceDescription,
    ByeNotification,
    ApplicationDefined,
    Unknown
}

public sealed class RealTimeTransportControlProtocolReport
{
    public required string SourceInternetProtocolAddress { get; init; }

    public required int SourcePortNumber { get; init; }

    public required RealTimeTransportControlProtocolPacketType PacketType { get; init; }

    public uint SynchronizationSourceIdentifier { get; init; }

    public DateTimeOffset CaptureTimestamp { get; init; } = DateTimeOffset.UtcNow;
}
