using System.Runtime.InteropServices;

namespace Intruder.Modules.Wireless;

public sealed class NetLinkAttributeRecord
{
    public required ushort AttributeType { get; init; }

    public required byte[] PayloadBytes { get; init; }
}

public sealed class NetLinkReceivedMessage
{
    public required ushort MessageType { get; init; }

    public required ushort MessageFlags { get; init; }

    public required byte GenericNetLinkCommand { get; init; }

    public required IReadOnlyList<NetLinkAttributeRecord> AttributeRecordList { get; init; }

    public required int ErrorNumber { get; init; }
}

public sealed class NetLinkRawSocketConnection : IDisposable
{
    private const int AddressFamilyNetLink = 16;
    private const int SocketTypeRaw = 3;
    private const int NetLinkProtocolGeneric = 16;
    private const int SocketOptionLevelSocket = 1;
    private const int SocketOptionReceiveTimeout = 20;

    public const int NetLinkMessageFlagRequest = 0x01;
    public const int NetLinkMessageFlagAcknowledge = 0x04;
    public const int NetLinkMessageFlagDump = 0x300;
    public const ushort NetLinkMessageTypeError = 2;
    public const ushort NetLinkMessageTypeDone = 3;
    public const ushort GenericNetLinkControllerFamilyId = 0x10;

    [DllImport("libc", SetLastError = true)]
    private static extern int socket(int domain, int type, int protocol);

    [DllImport("libc", SetLastError = true)]
    private static extern int bind(int socketFileDescriptor, byte[] socketAddress, int socketAddressLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int sendto(
        int socketFileDescriptor, byte[] messageBuffer, int messageLength, int flags,
        byte[] destinationAddress, int destinationAddressLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int recvfrom(
        int socketFileDescriptor, byte[] receiveBuffer, int receiveBufferLength, int flags,
        byte[]? sourceAddress, ref int sourceAddressLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int setsockopt(
        int socketFileDescriptor, int level, int optionName, byte[] optionValue, int optionLength);

    [DllImport("libc", SetLastError = true)]
    private static extern int close(int socketFileDescriptor);

    [DllImport("libc", SetLastError = true)]
    public static extern uint if_nametoindex(string interfaceName);

    private readonly int _socketFileDescriptor;
    private int _nextSequenceNumber = 1;

    private NetLinkRawSocketConnection(int socketFileDescriptor)
    {
        _socketFileDescriptor = socketFileDescriptor;
    }

    public static NetLinkRawSocketConnection? TryOpen(TimeSpan receiveTimeout)
    {
        var socketFileDescriptor = socket(AddressFamilyNetLink, SocketTypeRaw, NetLinkProtocolGeneric);
        if (socketFileDescriptor < 0)
        {
            return null;
        }

        var localAddress = BuildSockAddrNetLink(processIdentifier: 0, multicastGroupMask: 0);
        if (bind(socketFileDescriptor, localAddress, localAddress.Length) != 0)
        {
            close(socketFileDescriptor);
            return null;
        }

        var timeoutStruct = BuildTimeValStruct(receiveTimeout);
        setsockopt(socketFileDescriptor, SocketOptionLevelSocket, SocketOptionReceiveTimeout, timeoutStruct, timeoutStruct.Length);

        return new NetLinkRawSocketConnection(socketFileDescriptor);
    }

    public int SendGenericNetLinkMessage(
        ushort destinationFamilyId,
        int messageFlags,
        byte genericNetLinkCommand,
        IReadOnlyList<NetLinkAttributeRecord> attributeRecordList)
    {
        var sequenceNumber = _nextSequenceNumber++;

        var attributePayloadBytes = BuildAttributeBytes(attributeRecordList);
        var genericNetLinkHeaderBytes = new byte[] { genericNetLinkCommand, 1, 0, 0 };
        var payloadBytes = genericNetLinkHeaderBytes.Concat(attributePayloadBytes).ToArray();

        var totalMessageLength = 16 + payloadBytes.Length;
        var messageBytes = new byte[AlignToFour(totalMessageLength)];

        WriteUInt32LittleEndian(messageBytes, 0, (uint)totalMessageLength);
        WriteUInt16LittleEndian(messageBytes, 4, destinationFamilyId);
        WriteUInt16LittleEndian(messageBytes, 6, (ushort)messageFlags);
        WriteUInt32LittleEndian(messageBytes, 8, (uint)sequenceNumber);
        WriteUInt32LittleEndian(messageBytes, 12, 0);
        Array.Copy(payloadBytes, 0, messageBytes, 16, payloadBytes.Length);

        var destinationAddress = BuildSockAddrNetLink(processIdentifier: 0, multicastGroupMask: 0);
        sendto(_socketFileDescriptor, messageBytes, totalMessageLength, 0, destinationAddress, destinationAddress.Length);

        return sequenceNumber;
    }

    public IReadOnlyList<NetLinkReceivedMessage> ReceiveMessagesUntilDone(int maximumMessageCount = 4096)
    {
        var receivedMessageList = new List<NetLinkReceivedMessage>();
        var receiveBuffer = new byte[65536];
        var sourceAddressLength = 0;

        for (var iterationCount = 0; iterationCount < maximumMessageCount; iterationCount++)
        {
            var bytesReceivedCount = recvfrom(_socketFileDescriptor, receiveBuffer, receiveBuffer.Length, 0, null, ref sourceAddressLength);
            if (bytesReceivedCount <= 0)
            {
                break;
            }

            var sawDoneMessage = ParseNetLinkDatagram(receiveBuffer, bytesReceivedCount, receivedMessageList);
            if (sawDoneMessage)
            {
                break;
            }
        }

        return receivedMessageList;
    }

    private static bool ParseNetLinkDatagram(byte[] datagramBytes, int datagramLength, List<NetLinkReceivedMessage> receivedMessageList)
    {
        var currentOffset = 0;

        while (currentOffset + 16 <= datagramLength)
        {
            var messageLength = (int)ReadUInt32LittleEndian(datagramBytes, currentOffset);
            if (messageLength < 16)
            {
                break;
            }

            var messageType = ReadUInt16LittleEndian(datagramBytes, currentOffset + 4);
            var messageFlags = ReadUInt16LittleEndian(datagramBytes, currentOffset + 6);

            if (messageType == NetLinkMessageTypeDone)
            {
                return true;
            }

            if (messageType == NetLinkMessageTypeError)
            {
                var errorNumber = (int)ReadUInt32LittleEndian(datagramBytes, currentOffset + 16);
                receivedMessageList.Add(new NetLinkReceivedMessage
                {
                    MessageType = messageType,
                    MessageFlags = messageFlags,
                    GenericNetLinkCommand = 0,
                    AttributeRecordList = Array.Empty<NetLinkAttributeRecord>(),
                    ErrorNumber = errorNumber
                });

                if (errorNumber != 0)
                {
                    return true;
                }
            }
            else
            {
                var genericNetLinkCommand = datagramBytes[currentOffset + 16];
                var attributeStreamOffset = currentOffset + 16 + 4;
                var attributeStreamLength = messageLength - 16 - 4;

                var attributeRecordList = attributeStreamLength > 0
                    ? ParseAttributeStream(datagramBytes, attributeStreamOffset, attributeStreamLength)
                    : new List<NetLinkAttributeRecord>();

                receivedMessageList.Add(new NetLinkReceivedMessage
                {
                    MessageType = messageType,
                    MessageFlags = messageFlags,
                    GenericNetLinkCommand = genericNetLinkCommand,
                    AttributeRecordList = attributeRecordList,
                    ErrorNumber = 0
                });
            }

            currentOffset += AlignToFour(messageLength);
        }

        return false;
    }

    public static List<NetLinkAttributeRecord> ParseAttributeStream(byte[] sourceBytes, int streamOffset, int streamLength)
    {
        var attributeRecordList = new List<NetLinkAttributeRecord>();
        var currentOffset = streamOffset;
        var streamEndOffset = streamOffset + streamLength;

        while (currentOffset + 4 <= streamEndOffset)
        {
            var attributeLength = ReadUInt16LittleEndian(sourceBytes, currentOffset);
            var attributeType = (ushort)(ReadUInt16LittleEndian(sourceBytes, currentOffset + 2) & 0x3FFF);

            if (attributeLength < 4)
            {
                break;
            }

            var payloadLength = attributeLength - 4;
            var payloadBytes = new byte[payloadLength];
            if (payloadLength > 0)
            {
                Array.Copy(sourceBytes, currentOffset + 4, payloadBytes, 0, payloadLength);
            }

            attributeRecordList.Add(new NetLinkAttributeRecord
            {
                AttributeType = attributeType,
                PayloadBytes = payloadBytes
            });

            currentOffset += AlignToFour(attributeLength);
        }

        return attributeRecordList;
    }

    private static byte[] BuildAttributeBytes(IReadOnlyList<NetLinkAttributeRecord> attributeRecordList)
    {
        using var memoryStream = new MemoryStream();

        foreach (var attributeRecord in attributeRecordList)
        {
            var attributeLength = (ushort)(4 + attributeRecord.PayloadBytes.Length);
            var lengthBytes = BitConverter.GetBytes(attributeLength);
            var typeBytes = BitConverter.GetBytes(attributeRecord.AttributeType);

            memoryStream.Write(lengthBytes, 0, 2);
            memoryStream.Write(typeBytes, 0, 2);
            memoryStream.Write(attributeRecord.PayloadBytes, 0, attributeRecord.PayloadBytes.Length);

            var paddingByteCount = AlignToFour(attributeLength) - attributeLength;
            if (paddingByteCount > 0)
            {
                memoryStream.Write(new byte[paddingByteCount], 0, paddingByteCount);
            }
        }

        return memoryStream.ToArray();
    }

    private static byte[] BuildSockAddrNetLink(uint processIdentifier, uint multicastGroupMask)
    {
        var addressBytes = new byte[12];
        WriteUInt16LittleEndian(addressBytes, 0, AddressFamilyNetLink);
        WriteUInt16LittleEndian(addressBytes, 2, 0);
        WriteUInt32LittleEndian(addressBytes, 4, processIdentifier);
        WriteUInt32LittleEndian(addressBytes, 8, multicastGroupMask);
        return addressBytes;
    }

    private static byte[] BuildTimeValStruct(TimeSpan timeout)
    {
        var timeValBytes = new byte[16];
        var seconds = (long)timeout.TotalSeconds;
        var microseconds = (long)((timeout.TotalSeconds - seconds) * 1_000_000);

        BitConverter.GetBytes(seconds).CopyTo(timeValBytes, 0);
        BitConverter.GetBytes(microseconds).CopyTo(timeValBytes, 8);

        return timeValBytes;
    }

    private static int AlignToFour(int value) => (value + 3) & ~3;

    private static void WriteUInt16LittleEndian(byte[] buffer, int offset, ushort value)
    {
        buffer[offset] = (byte)(value & 0xFF);
        buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
    }

    private static void WriteUInt32LittleEndian(byte[] buffer, int offset, uint value)
    {
        buffer[offset] = (byte)(value & 0xFF);
        buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
        buffer[offset + 2] = (byte)((value >> 16) & 0xFF);
        buffer[offset + 3] = (byte)((value >> 24) & 0xFF);
    }

    public static ushort ReadUInt16LittleEndian(byte[] buffer, int offset)
    {
        return (ushort)(buffer[offset] | (buffer[offset + 1] << 8));
    }

    public static uint ReadUInt32LittleEndian(byte[] buffer, int offset)
    {
        return (uint)(buffer[offset] | (buffer[offset + 1] << 8) | (buffer[offset + 2] << 16) | (buffer[offset + 3] << 24));
    }

    public void Dispose()
    {
        close(_socketFileDescriptor);
    }
}
