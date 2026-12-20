using NetPenToolkit.Core.Abstractions;
using NetPenToolkit.Core.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace NetPenToolkit.Modules.SecureShell;

public sealed class SecureShellAuthenticationTestingModule : ICredentialTestableProtocolModule
{
    public string ProtocolName => "SecureShell";

    public int DefaultPortNumber => 22;

    public Task<ServiceBannerInformation> CaptureServiceBannerAsync(
        NetworkTargetDefinition targetDefinition,
        CancellationToken cancellationToken)
    {
        using var tcpClient = new System.Net.Sockets.TcpClient();
        tcpClient.Connect(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber);

        using var networkStream = tcpClient.GetStream();
        networkStream.ReadTimeout = (int)targetDefinition.ConnectionTimeout.TotalMilliseconds;

        var receiveBuffer = new byte[256];
        var bytesReadCount = 0;

        try
        {
            bytesReadCount = networkStream.Read(receiveBuffer, 0, receiveBuffer.Length);
        }
        catch (IOException)
        {
        }

        var rawBannerText = bytesReadCount > 0
            ? System.Text.Encoding.ASCII.GetString(receiveBuffer, 0, bytesReadCount).Trim()
            : null;

        return Task.FromResult(new ServiceBannerInformation
        {
            HostNameOrAddress = targetDefinition.HostNameOrAddress,
            PortNumber = targetDefinition.PortNumber,
            RawBannerText = rawBannerText,
            InferredProductName = rawBannerText?.Split('-').ElementAtOrDefault(2)?.Split(' ').FirstOrDefault()
        });
    }

    public async Task<CredentialAttemptResult> AttemptAuthenticationAsync(
        NetworkTargetDefinition targetDefinition,
        string userName,
        string password,
        CancellationToken cancellationToken)
    {
        var connectionInfo = new ConnectionInfo(
            targetDefinition.HostNameOrAddress,
            targetDefinition.PortNumber,
            userName,
            new PasswordAuthenticationMethod(userName, password))
        {
            Timeout = targetDefinition.ConnectionTimeout
        };

        using var sshClient = new SshClient(connectionInfo);

        try
        {
            await Task.Run(sshClient.Connect, cancellationToken);

            var wasSuccessful = sshClient.IsConnected;
            if (wasSuccessful)
            {
                sshClient.Disconnect();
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
        catch (SshAuthenticationException)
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
        catch (Exception exception) when (exception is SshConnectionException or SshOperationTimeoutException)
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
