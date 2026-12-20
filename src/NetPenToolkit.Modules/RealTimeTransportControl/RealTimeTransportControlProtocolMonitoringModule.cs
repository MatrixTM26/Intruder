using System.Net;
using System.Net.Sockets;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.RealTimeTransportControl;

public sealed class RealTimeTransportControlProtocolMonitoringModule
{
    public async Task<IReadOnlyList<RealTimeTransportControlProtocolReport>> CaptureReportsAsync(
        int listeningPortNumber,
        TimeSpan captureDuration,
        CancellationToken cancellationToken)
    {
        var capturedReportList = new List<RealTimeTransportControlProtocolReport>();

        using var udpClient = new UdpClient(listeningPortNumber);
        using var timeoutCancellationTokenSource = new CancellationTokenSource(captureDuration);
        using var linkedCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken, timeoutCancellationTokenSource.Token);

        try
        {
            while (!linkedCancellationTokenSource.IsCancellationRequested)
            {
                var receiveResult = await udpClient.ReceiveAsync(linkedCancellationTokenSource.Token);
                var parsedReport = TryParsePacket(receiveResult.Buffer, receiveResult.RemoteEndPoint);

                if (parsedReport is not null)
                {
                    capturedReportList.Add(parsedReport);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        return capturedReportList;
    }

    private static RealTimeTransportControlProtocolReport? TryParsePacket(byte[] packetBytes, IPEndPoint remoteEndPoint)
    {
        if (packetBytes.Length < 8)
        {
            return null;
        }

        var packetTypeIndicatorByte = packetBytes[1];
        var packetType = InterpretPacketType(packetTypeIndicatorByte);

        var synchronizationSourceIdentifier = (uint)(
            (packetBytes[4] << 24) |
            (packetBytes[5] << 16) |
            (packetBytes[6] << 8) |
            packetBytes[7]);

        return new RealTimeTransportControlProtocolReport
        {
            SourceInternetProtocolAddress = remoteEndPoint.Address.ToString(),
            SourcePortNumber = remoteEndPoint.Port,
            PacketType = packetType,
            SynchronizationSourceIdentifier = synchronizationSourceIdentifier
        };
    }

    private static RealTimeTransportControlProtocolPacketType InterpretPacketType(byte packetTypeIndicatorByte)
    {
        return packetTypeIndicatorByte switch
        {
            200 => RealTimeTransportControlProtocolPacketType.SenderReport,
            201 => RealTimeTransportControlProtocolPacketType.ReceiverReport,
            202 => RealTimeTransportControlProtocolPacketType.SourceDescription,
            203 => RealTimeTransportControlProtocolPacketType.ByeNotification,
            204 => RealTimeTransportControlProtocolPacketType.ApplicationDefined,
            _ => RealTimeTransportControlProtocolPacketType.Unknown
        };
    }
}
