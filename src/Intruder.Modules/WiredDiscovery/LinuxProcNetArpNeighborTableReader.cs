namespace Intruder.Modules.WiredDiscovery;

public sealed class LinuxProcNetArpNeighborTableReader
{
    private const string ProcNetArpFilePath = "/proc/net/arp";

    public Dictionary<string, string> ReadMacAddressByIpAddress()
    {
        var macAddressByIpAddress = new Dictionary<string, string>();

        if (!File.Exists(ProcNetArpFilePath))
        {
            return macAddressByIpAddress;
        }

        try
        {
            var fileLines = File.ReadAllLines(ProcNetArpFilePath);

            foreach (var fileLine in fileLines.Skip(1))
            {
                var columnValueArray = fileLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (columnValueArray.Length < 4)
                {
                    continue;
                }

                var ipAddress = columnValueArray[0];
                var hardwareAddress = columnValueArray[3];

                if (hardwareAddress == "00:00:00:00:00:00")
                {
                    continue;
                }

                macAddressByIpAddress[ipAddress] = hardwareAddress.ToUpperInvariant();
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return macAddressByIpAddress;
    }
}
