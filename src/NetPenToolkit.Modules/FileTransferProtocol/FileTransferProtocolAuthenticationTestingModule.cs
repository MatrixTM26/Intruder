using FluentFTP;
using FluentFTP.Exceptions;
using NetPenToolkit.Core.Abstractions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.FileTransferProtocol;

public sealed class FileTransferProtocolAuthenticationTestingModule : ICredentialTestableProtocolModule
{
    public string ProtocolName => "FileTransferProtocol";

    public int DefaultPortNumber => 21;

    public async Task<ServiceBannerInformation> CaptureServiceBannerAsync(
        NetworkTargetDefinition targetDefinition,
        CancellationToken cancellationToken)
    {
        using var tcpClient = new System.Net.Sockets.TcpClient();
        await tcpClient.ConnectAsync(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber, cancellationToken);

        using var networkStream = tcpClient.GetStream();
        networkStream.ReadTimeout = (int)targetDefinition.ConnectionTimeout.TotalMilliseconds;

        var receiveBuffer = new byte[512];
        var bytesReadCount = 0;

        try
        {
            bytesReadCount = await networkStream.ReadAsync(receiveBuffer, cancellationToken);
        }
        catch (IOException)
        {
        }

        var rawBannerText = bytesReadCount > 0
            ? System.Text.Encoding.ASCII.GetString(receiveBuffer, 0, bytesReadCount).Trim()
            : null;

        return new ServiceBannerInformation
        {
            HostNameOrAddress = targetDefinition.HostNameOrAddress,
            PortNumber = targetDefinition.PortNumber,
            RawBannerText = rawBannerText
        };
    }

    public async Task<CredentialAttemptResult> AttemptAuthenticationAsync(
        NetworkTargetDefinition targetDefinition,
        string userName,
        string password,
        CancellationToken cancellationToken)
    {
        using var ftpClient = new AsyncFtpClient(
            targetDefinition.HostNameOrAddress,
            userName,
            password,
            targetDefinition.PortNumber);

        ftpClient.Config.ConnectTimeout = (int)targetDefinition.ConnectionTimeout.TotalMilliseconds;
        ftpClient.Config.ValidateAnyCertificate = true;

        try
        {
            await ftpClient.Connect(cancellationToken);

            var wasSuccessful = ftpClient.IsConnected;
            if (wasSuccessful)
            {
                await ftpClient.Disconnect(cancellationToken);
            }

            return new CredentialAttemptResult
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                ProtocolName = ProtocolName,
                AttemptedUserName = userName,
                AttemptedPassword = password,
                WasAuthenticationSuccessful = wasSuccessful
            };
        }
        catch (FtpAuthenticationException)
        {
            return new CredentialAttemptResult
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                ProtocolName = ProtocolName,
                AttemptedUserName = userName,
                AttemptedPassword = password,
                WasAuthenticationSuccessful = false,
                FailureReason = "AuthenticationRejected"
            };
        }
        catch (Exception exception) when (exception is FtpException or TimeoutException or System.Net.Sockets.SocketException)
        {
            return new CredentialAttemptResult
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                ProtocolName = ProtocolName,
                AttemptedUserName = userName,
                AttemptedPassword = password,
                WasAuthenticationSuccessful = false,
                FailureReason = "ConnectionFailed"
            };
        }
    }
}
