using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.ServiceFingerprinting;

public sealed class ServiceBannerGrabbingService
{
    private static readonly Regex VersionTextExtractionPattern = new(@"(\d+\.\d+(\.\d+)?)", RegexOptions.Compiled);

    public async Task<ServiceBannerInformation> CaptureBannerAsync(
        string hostNameOrAddress,
        int portNumber,
        TimeSpan connectionTimeout,
        CancellationToken cancellationToken)
    {
        using var tcpClient = new TcpClient();

        try
        {
            using var timeoutCancellationTokenSource = new CancellationTokenSource(connectionTimeout);
            using var linkedCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(
                cancellationToken, timeoutCancellationTokenSource.Token);

            await tcpClient.ConnectAsync(hostNameOrAddress, portNumber, linkedCancellationTokenSource.Token);

            using var networkStream = tcpClient.GetStream();
            networkStream.ReadTimeout = (int)connectionTimeout.TotalMilliseconds;

            var receiveBuffer = new byte[2048];
            var bytesReadCount = 0;

            try
            {
                bytesReadCount = await networkStream.ReadAsync(receiveBuffer, linkedCancellationTokenSource.Token);
            }
            catch (IOException)
            {
            }

            var rawBannerText = bytesReadCount > 0
                ? Encoding.ASCII.GetString(receiveBuffer, 0, bytesReadCount).Trim()
                : null;

            return new ServiceBannerInformation
            {
                HostNameOrAddress = hostNameOrAddress,
                PortNumber = portNumber,
                RawBannerText = rawBannerText,
                InferredProductName = InferProductName(rawBannerText),
                InferredVersionText = InferVersionText(rawBannerText)
            };
        }
        catch (Exception exception) when (exception is SocketException or OperationCanceledException)
        {
            return new ServiceBannerInformation
            {
                HostNameOrAddress = hostNameOrAddress,
                PortNumber = portNumber,
                RawBannerText = null
            };
        }
    }

    private static string? InferProductName(string? rawBannerText)
    {
        if (string.IsNullOrWhiteSpace(rawBannerText))
        {
            return null;
        }

        var firstWhitespaceSeparatedToken = rawBannerText.Split(new[] { ' ', '-', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault();

        return firstWhitespaceSeparatedToken;
    }

    private static string? InferVersionText(string? rawBannerText)
    {
        if (string.IsNullOrWhiteSpace(rawBannerText))
        {
            return null;
        }

        var matchResult = VersionTextExtractionPattern.Match(rawBannerText);
        return matchResult.Success ? matchResult.Value : null;
    }
}
