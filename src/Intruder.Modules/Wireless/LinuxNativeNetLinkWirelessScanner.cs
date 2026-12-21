using Intruder.Core.Models;

namespace Intruder.Modules.Wireless;

public sealed class LinuxNativeNetLinkWirelessScanner
{
    private const byte ControllerCommandGetFamily = 3;
    private const ushort ControllerAttributeFamilyId = 1;
    private const ushort ControllerAttributeFamilyName = 2;

    private const byte NetLink80211CommandGetScan = 32;
    private const byte NetLink80211CommandTriggerScan = 33;

    private const ushort NetLink80211AttributeInterfaceIndex = 3;
    private const ushort NetLink80211AttributeBss = 47;

    private const ushort NetLink80211BssBssid = 1;
    private const ushort NetLink80211BssFrequency = 2;
    private const ushort NetLink80211BssCapability = 5;
    private const ushort NetLink80211BssInformationElements = 6;
    private const ushort NetLink80211BssSignalMilliBelMilliwatt = 7;
    private const ushort NetLink80211BssSignalUnspecified = 8;

    public IReadOnlyList<WirelessAccessPointRecord> ScanForAccessPoints(string? interfaceName, TimeSpan scanSettleDelay)
    {
        using var netLinkConnection = NetLinkRawSocketConnection.TryOpen(TimeSpan.FromSeconds(5));
        if (netLinkConnection is null)
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        var resolvedInterfaceName = interfaceName ?? FindFirstWirelessInterfaceName();
        if (resolvedInterfaceName is null)
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        var interfaceIndex = NetLinkRawSocketConnection.if_nametoindex(resolvedInterfaceName);
        if (interfaceIndex == 0)
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        var nl80211FamilyId = ResolveNl80211FamilyId(netLinkConnection);
        if (nl80211FamilyId is null)
        {
            return Array.Empty<WirelessAccessPointRecord>();
        }

        TriggerBackgroundScan(netLinkConnection, nl80211FamilyId.Value, interfaceIndex);
        Thread.Sleep(scanSettleDelay);

        return RetrieveScanResults(netLinkConnection, nl80211FamilyId.Value, interfaceIndex);
    }

    private static string? FindFirstWirelessInterfaceName()
    {
        const string sysClassNetDirectoryPath = "/sys/class/net";

        if (!Directory.Exists(sysClassNetDirectoryPath))
        {
            return null;
        }

        foreach (var networkInterfaceDirectoryPath in Directory.GetDirectories(sysClassNetDirectoryPath))
        {
            var interfaceName = Path.GetFileName(networkInterfaceDirectoryPath);

            if (Directory.Exists(Path.Combine(networkInterfaceDirectoryPath, "wireless"))
                || Directory.Exists(Path.Combine(networkInterfaceDirectoryPath, "phy80211")))
            {
                return interfaceName;
            }
        }

        return null;
    }

    private static ushort? ResolveNl80211FamilyId(NetLinkRawSocketConnection netLinkConnection)
    {
        var familyNameBytes = System.Text.Encoding.ASCII.GetBytes("nl80211\0");

        netLinkConnection.SendGenericNetLinkMessage(
            NetLinkRawSocketConnection.GenericNetLinkControllerFamilyId,
            NetLinkRawSocketConnection.NetLinkMessageFlagRequest,
            ControllerCommandGetFamily,
            new[]
            {
                new NetLinkAttributeRecord { AttributeType = ControllerAttributeFamilyName, PayloadBytes = familyNameBytes }
            });

        var receivedMessageList = netLinkConnection.ReceiveMessagesUntilDone();

        foreach (var receivedMessage in receivedMessageList)
        {
            foreach (var attributeRecord in receivedMessage.AttributeRecordList)
            {
                if (attributeRecord.AttributeType == ControllerAttributeFamilyId && attributeRecord.PayloadBytes.Length >= 2)
                {
                    return NetLinkRawSocketConnection.ReadUInt16LittleEndian(attributeRecord.PayloadBytes, 0);
                }
            }
        }

        return null;
    }

    private static void TriggerBackgroundScan(NetLinkRawSocketConnection netLinkConnection, ushort nl80211FamilyId, uint interfaceIndex)
    {
        netLinkConnection.SendGenericNetLinkMessage(
            nl80211FamilyId,
            NetLinkRawSocketConnection.NetLinkMessageFlagRequest | NetLinkRawSocketConnection.NetLinkMessageFlagAcknowledge,
            NetLink80211CommandTriggerScan,
            new[]
            {
                new NetLinkAttributeRecord { AttributeType = NetLink80211AttributeInterfaceIndex, PayloadBytes = BitConverter.GetBytes(interfaceIndex) }
            });

        netLinkConnection.ReceiveMessagesUntilDone(maximumMessageCount: 1);
    }

    private static List<WirelessAccessPointRecord> RetrieveScanResults(
        NetLinkRawSocketConnection netLinkConnection, ushort nl80211FamilyId, uint interfaceIndex)
    {
        netLinkConnection.SendGenericNetLinkMessage(
            nl80211FamilyId,
            NetLinkRawSocketConnection.NetLinkMessageFlagRequest | NetLinkRawSocketConnection.NetLinkMessageFlagDump,
            NetLink80211CommandGetScan,
            new[]
            {
                new NetLinkAttributeRecord { AttributeType = NetLink80211AttributeInterfaceIndex, PayloadBytes = BitConverter.GetBytes(interfaceIndex) }
            });

        var receivedMessageList = netLinkConnection.ReceiveMessagesUntilDone();
        var accessPointRecordList = new List<WirelessAccessPointRecord>();

        foreach (var receivedMessage in receivedMessageList)
        {
            if (receivedMessage.GenericNetLinkCommand != 34 && receivedMessage.GenericNetLinkCommand != 32)
            {
                continue;
            }

            var bssAttribute = receivedMessage.AttributeRecordList.FirstOrDefault(a => a.AttributeType == NetLink80211AttributeBss);
            if (bssAttribute is null)
            {
                continue;
            }

            var nestedAttributeList = NetLinkRawSocketConnection.ParseAttributeStream(bssAttribute.PayloadBytes, 0, bssAttribute.PayloadBytes.Length);
            var accessPointRecord = BuildAccessPointRecordFromBssAttributes(nestedAttributeList);

            if (accessPointRecord is not null)
            {
                accessPointRecordList.Add(accessPointRecord);
            }
        }

        return accessPointRecordList;
    }

    private static WirelessAccessPointRecord? BuildAccessPointRecordFromBssAttributes(List<NetLinkAttributeRecord> nestedAttributeList)
    {
        string? basicServiceSetIdentifier = null;
        string? serviceSetIdentifier = null;
        var channelNumber = 0;
        var signalStrengthPercentage = 0;
        var isPrivacyEnabled = false;

        foreach (var nestedAttribute in nestedAttributeList)
        {
            switch (nestedAttribute.AttributeType)
            {
                case NetLink80211BssBssid when nestedAttribute.PayloadBytes.Length == 6:
                    basicServiceSetIdentifier = string.Join(":", nestedAttribute.PayloadBytes.Select(b => b.ToString("X2")));
                    break;

                case NetLink80211BssFrequency when nestedAttribute.PayloadBytes.Length >= 4:
                    var frequencyMegaHertz = NetLinkRawSocketConnection.ReadUInt32LittleEndian(nestedAttribute.PayloadBytes, 0);
                    channelNumber = ConvertFrequencyMegaHertzToChannelNumber(frequencyMegaHertz);
                    break;

                case NetLink80211BssCapability when nestedAttribute.PayloadBytes.Length >= 2:
                    var capabilityInformation = NetLinkRawSocketConnection.ReadUInt16LittleEndian(nestedAttribute.PayloadBytes, 0);
                    isPrivacyEnabled = (capabilityInformation & 0x0010) != 0;
                    break;

                case NetLink80211BssSignalMilliBelMilliwatt when nestedAttribute.PayloadBytes.Length >= 4:
                    var signalMilliBelMilliwatt = (int)NetLinkRawSocketConnection.ReadUInt32LittleEndian(nestedAttribute.PayloadBytes, 0);
                    signalStrengthPercentage = ConvertDecibelMilliwattsToPercentage(signalMilliBelMilliwatt / 100);
                    break;

                case NetLink80211BssSignalUnspecified when nestedAttribute.PayloadBytes.Length >= 1:
                    signalStrengthPercentage = (int)Math.Round(nestedAttribute.PayloadBytes[0] * 100.0 / 255.0);
                    break;

                case NetLink80211BssInformationElements:
                    serviceSetIdentifier = ExtractServiceSetIdentifierFromInformationElements(nestedAttribute.PayloadBytes);
                    break;
            }
        }

        if (basicServiceSetIdentifier is null)
        {
            return null;
        }

        return new WirelessAccessPointRecord
        {
            ServiceSetIdentifier = string.IsNullOrWhiteSpace(serviceSetIdentifier) ? "HiddenNetwork" : serviceSetIdentifier,
            BasicServiceSetIdentifier = basicServiceSetIdentifier,
            SignalStrengthPercentage = signalStrengthPercentage,
            SecurityProtocolDescription = isPrivacyEnabled ? "Encrypted" : "Open",
            ChannelNumber = channelNumber
        };
    }

    private static string? ExtractServiceSetIdentifierFromInformationElements(byte[] informationElementBytes)
    {
        var currentOffset = 0;

        while (currentOffset + 2 <= informationElementBytes.Length)
        {
            var elementType = informationElementBytes[currentOffset];
            var elementLength = informationElementBytes[currentOffset + 1];
            var elementDataOffset = currentOffset + 2;

            if (elementDataOffset + elementLength > informationElementBytes.Length)
            {
                break;
            }

            if (elementType == 0)
            {
                return System.Text.Encoding.UTF8.GetString(informationElementBytes, elementDataOffset, elementLength);
            }

            currentOffset = elementDataOffset + elementLength;
        }

        return null;
    }

    private static int ConvertFrequencyMegaHertzToChannelNumber(uint frequencyMegaHertz)
    {
        if (frequencyMegaHertz >= 2412 && frequencyMegaHertz <= 2484)
        {
            return (int)((frequencyMegaHertz - 2412) / 5) + 1;
        }

        if (frequencyMegaHertz >= 5000)
        {
            return (int)((frequencyMegaHertz - 5000) / 5);
        }

        return 0;
    }

    private static int ConvertDecibelMilliwattsToPercentage(int signalDecibelMilliwatts)
    {
        if (signalDecibelMilliwatts <= -100)
        {
            return 0;
        }

        if (signalDecibelMilliwatts >= -50)
        {
            return 100;
        }

        return 2 * (signalDecibelMilliwatts + 100);
    }
}
