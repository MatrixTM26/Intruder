using System.Net.Sockets;
using NetPenToolkit.Core.Abstractions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.RemoteDesktopProtocol;

public sealed class RemoteDesktopProtocolReconnaissanceModule : IProtocolTestModule
{
    public string ProtocolName => "RemoteDesktopProtocol";

    public int DefaultPortNumber => 3389;

    public async Task<ServiceBannerInformation> CaptureServiceBannerAsync(
        NetworkTargetDefinition targetDefinition,
        CancellationToken cancellationToken)
    {
        using var tcpClient = new TcpClient();

        try
        {
            using var timeoutCancellationTokenSource = new CancellationTokenSource(targetDefinition.ConnectionTimeout);
            using var linkedCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timeoutCancellationTokenSource.Token);

            await tcpClient.ConnectAsync(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber, linkedCancellationTokenSource.Token);

            using var networkStream = tcpClient.GetStream();

            var connectionRequestPacket = BuildX224ConnectionRequestPacket();
            await networkStream.WriteAsync(connectionRequestPacket, linkedCancellationTokenSource.Token);

            var responseBuffer = new byte[256];
            var bytesReadCount = await networkStream.ReadAsync(responseBuffer, linkedCancellationTokenSource.Token);

            var negotiatedSecurityProtocol = bytesReadCount >= 19
                ? InterpretNegotiatedSecurityProtocol(responseBuffer[15])
                : "Unknown";

            return new ServiceBannerInformation
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                PortNumber = targetDefinition.PortNumber,
                RawBannerText = bytesReadCount > 0
                    ? $"X224ConnectionConfirmReceived ByteCount={bytesReadCount} NegotiatedSecurityProtocol={negotiatedSecurityProtocol}"
                    : null,
                InferredProductName = "MicrosoftRemoteDesktopService",
                InferredVersionText = negotiatedSecurityProtocol
            };
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException or IOException)
        {
            return new ServiceBannerInformation
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                PortNumber = targetDefinition.PortNumber,
                RawBannerText = null
            };
        }
    }

    private static byte[] BuildX224ConnectionRequestPacket()
    {
        var negotiationRequestCookiePayload = System.Text.Encoding.ASCII.GetBytes("Cookie: mstshash=NetPenToolkit\r\n");

        var x224LengthIndicatorByte = (byte)(negotiationRequestCookiePayload.Length + 6);
        var x224Header = new byte[]
        {
            x224LengthIndicatorByte,
            0xE0,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00
        };

        var x224Body = x224Header.Concat(negotiationRequestCookiePayload).ToArray();

        var tpktTotalLength = (ushort)(x224Body.Length + 4);
        var tpktHeader = new byte[]
        {
            0x03,
            0x00,
            (byte)(tpktTotalLength >> 8),
            (byte)(tpktTotalLength & 0xFF)
        };

        return tpktHeader.Concat(x224Body).ToArray();
    }

    private static string InterpretNegotiatedSecurityProtocol(byte protocolIndicatorByte)
    {
        return protocolIndicatorByte switch
        {
            0x00 => "StandardRdpSecurity",
            0x01 => "TransportLayerSecurity",
            0x02 => "CredentialSecuritySupportProvider",
            0x08 => "CredentialSecuritySupportProviderWithEarlyUserAuthentication",
            _ => $"UnknownIndicator({protocolIndicatorByte})"
        };
    }
}
