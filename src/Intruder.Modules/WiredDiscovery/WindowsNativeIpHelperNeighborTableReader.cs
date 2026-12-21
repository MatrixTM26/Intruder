using System.Net;
using System.Runtime.InteropServices;

namespace Intruder.Modules.WiredDiscovery;

public sealed class WindowsNativeIpHelperNeighborTableReader
{
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetIpNetTable(IntPtr ipNetTablePointer, ref int sizePointer, bool shouldSort);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpNetRow
    {
        public int InterfaceIndex;
        public int PhysicalAddressLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] PhysicalAddressBytes;
        public int InternetAddress;
        public int RowType;
    }

    public Dictionary<string, string> ReadMacAddressByIpAddress()
    {
        var macAddressByIpAddress = new Dictionary<string, string>();

        var requiredSize = 0;
        GetIpNetTable(IntPtr.Zero, ref requiredSize, false);
        if (requiredSize <= 0)
        {
            return macAddressByIpAddress;
        }

        var tableBufferPointer = Marshal.AllocHGlobal(requiredSize);

        try
        {
            var getTableResult = GetIpNetTable(tableBufferPointer, ref requiredSize, false);
            if (getTableResult != 0)
            {
                return macAddressByIpAddress;
            }

            var entryCount = Marshal.ReadInt32(tableBufferPointer);
            var rowSize = Marshal.SizeOf<MibIpNetRow>();
            var firstRowPointer = IntPtr.Add(tableBufferPointer, 4);

            for (var rowIndex = 0; rowIndex < entryCount; rowIndex++)
            {
                var currentRowPointer = IntPtr.Add(firstRowPointer, rowIndex * rowSize);
                var row = Marshal.PtrToStructure<MibIpNetRow>(currentRowPointer);

                if (row.PhysicalAddressLength != 6)
                {
                    continue;
                }

                var ipAddress = new IPAddress(BitConverter.GetBytes(row.InternetAddress)).ToString();
                var macAddress = string.Join(":", row.PhysicalAddressBytes.Take(6).Select(b => b.ToString("X2")));

                if (macAddress == "00:00:00:00:00:00")
                {
                    continue;
                }

                macAddressByIpAddress[ipAddress] = macAddress;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(tableBufferPointer);
        }

        return macAddressByIpAddress;
    }
}
