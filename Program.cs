// Program.cs
// Fully working LLDP scanner for latest SharpPcap (>=6.0) and PacketDotNet
// Run as root/Administrator to capture packets.

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using SharpPcap;
using PacketDotNet;

class Program
{
    static void Main(string[] args)
    {
        Console.WriteLine("LLDP Scanner — capture LLDP packets from interfaces\n");

        var devices = CaptureDeviceList.Instance;
        if (devices.Count < 1)
        {
            Console.WriteLine("No capture devices found. Make sure you have libpcap/WinPcap/Npcap installed and run as root/admin.");
            return;
        }

        for (int i = 0; i < devices.Count; i++)
            Console.WriteLine($"{i}: {devices[i].Description ?? devices[i].Name}");

        Console.WriteLine("\nEnter interface index to open, or 'a' to open all interfaces:");
        string choice = Console.ReadLine()?.Trim();

        List<ICaptureDevice> opened = new();
        if (choice?.ToLowerInvariant() == "a")
        {
            foreach (var d in devices) { OpenAndStart(d); opened.Add(d); }
        }
        else
        {
            if (!int.TryParse(choice, out int idx) || idx < 0 || idx >= devices.Count)
            {
                Console.WriteLine("Invalid index.");
                return;
            }
            var dev = devices[idx];
            OpenAndStart(dev); opened.Add(dev);
        }

        Console.WriteLine($"Started capture on {opened.Count} device(s). Press Ctrl+C to quit.\n");

        var exitEvent = new ManualResetEvent(false);
        Console.CancelKeyPress += (s, e) => { e.Cancel = true; exitEvent.Set(); };
        exitEvent.WaitOne();

        foreach (var d in opened)
        {
            try { if (d.Started) d.StopCapture(); d.Close(); } catch { }
        }
        Console.WriteLine("Exiting.");
    }

    static void OpenAndStart(ICaptureDevice device)
    {
        try
        {
            device.Open();
            try { device.Filter = "ether proto 0x88cc"; } catch { }
            device.OnPacketArrival += Device_OnPacketArrival;
            device.StartCapture();
            Console.WriteLine($"Started capture on: {device.Description ?? device.Name}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Failed to open device {device.Name}: {ex.Message}");
        }
    }

    private static void Device_OnPacketArrival(object sender, PacketCapture e)
    {
        try { ProcessRawPacket(e.GetPacket()); }
        catch (Exception ex) { Console.WriteLine($"Packet parse error: {ex.Message}"); }
    }

    private static void ProcessRawPacket(RawCapture raw)
    {
        try
        {
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var eth = packet.Extract<EthernetPacket>();
            if (eth == null || (ushort)eth.Type != 0x88cc) return;

            var payload = eth.PayloadData;
            var lldp = LldpParser.Parse(payload);

            Console.WriteLine($"[{raw.Timeval.Date:yyyy-MM-dd HH:mm:ss.fff}] LLDP from {eth.SourceHardwareAddress} -> {eth.DestinationHardwareAddress}");
            if (lldp.ChassisId != null) Console.WriteLine($"  ChassisID: [{lldp.ChassisId.Subtype}] {lldp.ChassisId.Value}");
            if (lldp.PortId != null) Console.WriteLine($"  PortID:    [{lldp.PortId.Subtype}] {lldp.PortId.Value}");
            if (lldp.TtlSeconds != null) Console.WriteLine($"  TTL:       {lldp.TtlSeconds}");
            if (!string.IsNullOrEmpty(lldp.PortDescription)) Console.WriteLine($"  PortDesc:  {lldp.PortDescription}");
            if (!string.IsNullOrEmpty(lldp.SystemName)) Console.WriteLine($"  SysName:   {lldp.SystemName}");
            if (!string.IsNullOrEmpty(lldp.SystemDescription)) Console.WriteLine($"  SysDesc:   {lldp.SystemDescription}");
        }
        catch (Exception ex) { Console.WriteLine($"ProcessRawPacket error: {ex.Message}"); }
    }
}

// Minimal LLDP parser supporting Chassis ID, Port ID, TTL, System Name/Desc
public static class LldpParser
{
    public static LldpPacket Parse(byte[] payload)
    {
        var pkt = new LldpPacket();
        if (payload == null || payload.Length < 4) return pkt;
        int offset = 0;

        while (offset + 2 <= payload.Length)
        {
            ushort header = (ushort)((payload[offset] << 8) | payload[offset + 1]);
            offset += 2;
            int type = (header >> 9) & 0x7F;
            int length = header & 0x01FF;
            if (type == 0 || offset + length > payload.Length) break;
            var tlvData = new byte[length];
            Array.Copy(payload, offset, tlvData, 0, length);

            switch (type)
            {
                case 1: pkt.ChassisId = new LldpId { Subtype = tlvData[0], Value = Encoding.ASCII.GetString(tlvData,1,length-1) }; break;
                case 2: pkt.PortId = new LldpId { Subtype = tlvData[0], Value = Encoding.ASCII.GetString(tlvData,1,length-1) }; break;
                case 3: pkt.TtlSeconds = (ushort)((tlvData[0]<<8)|tlvData[1]); break;
                case 4: pkt.PortDescription = Encoding.ASCII.GetString(tlvData); break;
                case 5: pkt.SystemName = Encoding.ASCII.GetString(tlvData); break;
                case 6: pkt.SystemDescription = Encoding.ASCII.GetString(tlvData); break;
            }

            offset += length;
        }

        return pkt;
    }
}

public class LldpPacket
{
    public LldpId? ChassisId { get; set; }
    public LldpId? PortId { get; set; }
    public ushort? TtlSeconds { get; set; }
    public string PortDescription { get; set; } = string.Empty;
    public string SystemName { get; set; } = string.Empty;
    public string SystemDescription { get; set; } = string.Empty;
}

public class LldpId
{
    public byte Subtype { get; set; }
    public string Value { get; set; } = string.Empty;
}
