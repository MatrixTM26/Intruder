using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Modules.Wireless;

public sealed class WirelessNetworkScanningService
{
    public async Task<IReadOnlyList<WirelessAccessPointRecord>> ScanForAccessPointsAsync(
        string? interfaceName,
        CancellationToken cancellationToken)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return await ScanUsingWindowsNetShellAsync(cancellationToken);
        }

        if (IsRunningUnderTermux())
        {
            return await ScanUsingTermuxWifiUtilityAsync(cancellationToken);
        }

        return await ScanUsingNetworkManagerCommandLineAsync(interfaceName, cancellationToken);
    }

    private static bool IsRunningUnderTermux()
    {
        return Directory.Exists("/data/data/com.termux")
            || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TERMUX_VERSION"));
    }

    private async Task<IReadOnlyList<WirelessAccessPointRecord>> ScanUsingNetworkManagerCommandLineAsync(
        string? interfaceName,
        CancellationToken cancellationToken)
    {
        var commandArguments = "-t -f SSID,BSSID,SIGNAL,SECURITY,CHAN device wifi list";
        if (!string.IsNullOrWhiteSpace(interfaceName))
        {
            commandArguments += $" ifname {interfaceName}";
        }

        var commandOutputText = await RunShellCommandAndCaptureOutputAsync("nmcli", commandArguments, cancellationToken);
        if (commandOutputText is null)
        {
            commandOutputText = await RunShellCommandAndCaptureOutputAsync(
                "iwlist", $"{interfaceName ?? "wlan0"} scan", cancellationToken);

            return ParseIwlistOutput(commandOutputText ?? string.Empty);
        }

        return ParseNmcliOutput(commandOutputText);
    }

    private async Task<IReadOnlyList<WirelessAccessPointRecord>> ScanUsingTermuxWifiUtilityAsync(
        CancellationToken cancellationToken)
    {
        var commandOutputText = await RunShellCommandAndCaptureOutputAsync(
            "termux-wifi-scaninfo", string.Empty, cancellationToken);

        if (string.IsNullOrWhiteSpace(commandOutputText))
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        return ParseTermuxWifiScanInfoJson(commandOutputText);
    }

    private async Task<IReadOnlyList<WirelessAccessPointRecord>> ScanUsingWindowsNetShellAsync(
        CancellationToken cancellationToken)
    {
        var commandOutputText = await RunShellCommandAndCaptureOutputAsync(
            "netsh", "wlan show networks mode=bssid", cancellationToken);

        return ParseNetShWlanOutput(commandOutputText ?? string.Empty);
    }

    private static async Task<string?> RunShellCommandAndCaptureOutputAsync(
        string fileName,
        string arguments,
        CancellationToken cancellationToken)
    {
        try
        {
            var processStartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(processStartInfo);
            if (process is null)
            {
                return null;
            }

            var standardOutputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken);

            return await standardOutputTask;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or IOException)
        {
            return null;
        }
    }

    private static List<WirelessAccessPointRecord> ParseNmcliOutput(string commandOutputText)
    {
        var accessPointRecordList = new List<WirelessAccessPointRecord>();

        foreach (var outputLine in commandOutputText.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var fieldValueArray = outputLine.Split(':');
            if (fieldValueArray.Length < 5)
            {
                continue;
            }

            accessPointRecordList.Add(new WirelessAccessPointRecord
            {
                ServiceSetIdentifier = fieldValueArray[0],
                BasicServiceSetIdentifier = fieldValueArray[1],
                SignalStrengthPercentage = int.TryParse(fieldValueArray[2], out var parsedSignalStrength) ? parsedSignalStrength : 0,
                SecurityProtocolDescription = fieldValueArray[3],
                ChannelNumber = int.TryParse(fieldValueArray[4], out var parsedChannelNumber) ? parsedChannelNumber : 0
            });
        }

        return accessPointRecordList;
    }

    private static List<WirelessAccessPointRecord> ParseIwlistOutput(string commandOutputText)
    {
        var accessPointRecordList = new List<WirelessAccessPointRecord>();
        var cellBlockPattern = new Regex(@"Cell \d+ - Address: (?<Address>[0-9A-Fa-f:]{17})");
        var essidPattern = new Regex("ESSID:\"(?<Essid>.*?)\"");
        var qualityPattern = new Regex(@"Quality=(?<Quality>\d+)/(?<Maximum>\d+)");
        var channelPattern = new Regex(@"Channel:(?<Channel>\d+)");
        var encryptionPattern = new Regex(@"Encryption key:(?<Encryption>on|off)");

        var cellBlockList = Regex.Split(commandOutputText, @"(?=Cell \d+ - Address:)");

        foreach (var cellBlockText in cellBlockList)
        {
            var addressMatch = cellBlockPattern.Match(cellBlockText);
            if (!addressMatch.Success)
            {
                continue;
            }

            var essidMatch = essidPattern.Match(cellBlockText);
            var qualityMatch = qualityPattern.Match(cellBlockText);
            var channelMatch = channelPattern.Match(cellBlockText);
            var encryptionMatch = encryptionPattern.Match(cellBlockText);

            var signalStrengthPercentage = 0;
            if (qualityMatch.Success
                && int.TryParse(qualityMatch.Groups["Quality"].Value, out var qualityValue)
                && int.TryParse(qualityMatch.Groups["Maximum"].Value, out var maximumValue)
                && maximumValue > 0)
            {
                signalStrengthPercentage = (int)Math.Round(qualityValue * 100.0 / maximumValue);
            }

            accessPointRecordList.Add(new WirelessAccessPointRecord
            {
                ServiceSetIdentifier = essidMatch.Success ? essidMatch.Groups["Essid"].Value : "HiddenNetwork",
                BasicServiceSetIdentifier = addressMatch.Groups["Address"].Value,
                SignalStrengthPercentage = signalStrengthPercentage,
                SecurityProtocolDescription = encryptionMatch.Success && encryptionMatch.Groups["Encryption"].Value == "on"
                    ? "Encrypted"
                    : "Open",
                ChannelNumber = channelMatch.Success && int.TryParse(channelMatch.Groups["Channel"].Value, out var parsedChannel)
                    ? parsedChannel
                    : 0
            });
        }

        return accessPointRecordList;
    }

    private static List<WirelessAccessPointRecord> ParseTermuxWifiScanInfoJson(string commandOutputText)
    {
        var accessPointRecordList = new List<WirelessAccessPointRecord>();

        try
        {
            using var jsonDocument = System.Text.Json.JsonDocument.Parse(commandOutputText);
            foreach (var networkElement in jsonDocument.RootElement.EnumerateArray())
            {
                accessPointRecordList.Add(new WirelessAccessPointRecord
                {
                    ServiceSetIdentifier = networkElement.TryGetProperty("ssid", out var ssidElement)
                        ? ssidElement.GetString() ?? "HiddenNetwork"
                        : "HiddenNetwork",
                    BasicServiceSetIdentifier = networkElement.TryGetProperty("bssid", out var bssidElement)
                        ? bssidElement.GetString()
                        : null,
                    SignalStrengthPercentage = networkElement.TryGetProperty("rssi", out var rssiElement) && rssiElement.TryGetInt32(out var rssiValue)
                        ? Math.Clamp((rssiValue + 100) * 2, 0, 100)
                        : 0,
                    SecurityProtocolDescription = networkElement.TryGetProperty("capabilities", out var capabilitiesElement)
                        ? capabilitiesElement.GetString()
                        : null,
                    ChannelNumber = networkElement.TryGetProperty("frequency", out var frequencyElement) && frequencyElement.TryGetInt32(out var frequencyValue)
                        ? ConvertFrequencyMegaHertzToChannelNumber(frequencyValue)
                        : 0
                });
            }
        }
        catch (System.Text.Json.JsonException)
        {
        }

        return accessPointRecordList;
    }

    private static int ConvertFrequencyMegaHertzToChannelNumber(int frequencyMegaHertz)
    {
        if (frequencyMegaHertz >= 2412 && frequencyMegaHertz <= 2484)
        {
            return (frequencyMegaHertz - 2412) / 5 + 1;
        }

        if (frequencyMegaHertz >= 5000)
        {
            return (frequencyMegaHertz - 5000) / 5;
        }

        return 0;
    }

    private static List<WirelessAccessPointRecord> ParseNetShWlanOutput(string commandOutputText)
    {
        var accessPointRecordList = new List<WirelessAccessPointRecord>();
        var ssidPattern = new Regex(@"SSID \d+ : (?<Ssid>.*)");
        var bssidPattern = new Regex(@"BSSID \d+\s*: (?<Bssid>[0-9a-fA-F:]{17})");
        var signalPattern = new Regex(@"Signal\s*: (?<Signal>\d+)%");
        var authenticationPattern = new Regex(@"Authentication\s*: (?<Authentication>.*)");
        var channelPattern = new Regex(@"Channel\s*: (?<Channel>\d+)");

        var currentServiceSetIdentifier = string.Empty;
        var currentSecurityDescription = string.Empty;

        foreach (var outputLine in commandOutputText.Split('\n'))
        {
            var ssidMatch = ssidPattern.Match(outputLine);
            if (ssidMatch.Success)
            {
                currentServiceSetIdentifier = ssidMatch.Groups["Ssid"].Value.Trim();
                continue;
            }

            var authenticationMatch = authenticationPattern.Match(outputLine);
            if (authenticationMatch.Success)
            {
                currentSecurityDescription = authenticationMatch.Groups["Authentication"].Value.Trim();
                continue;
            }

            var bssidMatch = bssidPattern.Match(outputLine);
            var signalMatch = signalPattern.Match(outputLine);
            var channelMatch = channelPattern.Match(outputLine);

            if (bssidMatch.Success)
            {
                accessPointRecordList.Add(new WirelessAccessPointRecord
                {
                    ServiceSetIdentifier = string.IsNullOrWhiteSpace(currentServiceSetIdentifier) ? "HiddenNetwork" : currentServiceSetIdentifier,
                    BasicServiceSetIdentifier = bssidMatch.Groups["Bssid"].Value,
                    SignalStrengthPercentage = signalMatch.Success && int.TryParse(signalMatch.Groups["Signal"].Value, out var parsedSignal) ? parsedSignal : 0,
                    SecurityProtocolDescription = currentSecurityDescription,
                    ChannelNumber = channelMatch.Success && int.TryParse(channelMatch.Groups["Channel"].Value, out var parsedChannel) ? parsedChannel : 0
                });
            }
        }

        return accessPointRecordList;
    }
}
