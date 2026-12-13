"""Small, deliberately limited classic-PCAP reader for packet research."""

from collections import Counter
from ipaddress import IPv4Address
import struct

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


def analyze(data: bytes) -> dict:
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("capture exceeds 64 MiB")
    if len(data) < 24 or data[:4] not in MAGICS:
        raise ValueError("expected classic PCAP; export pcapng as PCAP in Wireshark first")
    endian, resolution = MAGICS[data[:4]]
    major, minor, _, _, snaplen, linktype = struct.unpack_from(endian + "HHiIII", data, 4)
    if (major, minor) != (2, 4) or snaplen < 1 or linktype != 1:
        raise ValueError("only PCAP 2.4 with plain Ethernet link type 1 is supported")
    counts = Counter()
    protocols = Counter()
    flows = Counter()
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError("truncated PCAP record header")
        seconds, fraction, captured, original = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if fraction >= resolution or captured > snaplen or captured > original:
            raise ValueError("invalid PCAP record lengths or timestamp")
        if offset + captured > len(data):
            raise ValueError("truncated PCAP record data")
        frame = memoryview(data)[offset:offset + captured]
        offset += captured
        counts["packets"] += 1
        counts["captured_bytes"] += captured
        counts["original_bytes"] += original
        if captured < original:
            counts["snaplen_truncated_packets"] += 1
        if len(frame) < 14:
            counts["malformed_or_short_frames"] += 1
            continue
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        start = 14
        # Support at most two 802.1Q / 802.1ad tags.
        for _ in range(2):
            if ethertype not in (0x8100, 0x88A8):
                break
            if len(frame) < start + 4:
                break
            ethertype = struct.unpack_from("!H", frame, start + 2)[0]
            start += 4
        if ethertype != 0x0800:
            counts["unsupported_ethertype_packets"] += 1
            continue
        packet = frame[start:]
        if len(packet) < 20:
            counts["malformed_or_short_frames"] += 1
            continue
        ihl = (packet[0] & 15) * 4
        total = struct.unpack_from("!H", packet, 2)[0]
        if packet[0] >> 4 != 4 or ihl < 20 or len(packet) < ihl or total < ihl:
            counts["malformed_or_short_frames"] += 1
            continue
        if total > len(packet):
            counts["incomplete_ipv4_packets"] += 1
        packet = packet[:min(total, len(packet))]
        protocol_id = packet[9]
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(protocol_id, f"IPv4-{protocol_id}")
        protocols[protocol] += 1
        counts["ipv4_packets"] += 1
        # Both noninitial fragments and first fragments with MF are excluded from flows.
        if struct.unpack_from("!H", packet, 6)[0] & 0x3FFF:
            counts["fragmented_ipv4_packets"] += 1
            continue
        if protocol_id not in (6, 17):
            continue
        transport = packet[ihl:]
        minimum = 20 if protocol_id == 6 else 8
        if len(transport) < minimum:
            counts["short_transport_headers"] += 1
            continue
        if protocol_id == 6:
            tcp_size = (transport[12] >> 4) * 4
            if tcp_size < 20 or tcp_size > len(transport):
                counts["short_transport_headers"] += 1
                continue
        else:
            udp_size = struct.unpack_from("!H", transport, 4)[0]
            if udp_size < 8 or udp_size != total - ihl:
                counts["invalid_udp_lengths"] += 1
                continue
        source_port, destination_port = struct.unpack_from("!HH", transport)
        source = str(IPv4Address(bytes(packet[12:16])))
        destination = str(IPv4Address(bytes(packet[16:20])))
        flows[(source, source_port, destination, destination_port, protocol)] += 1
    return {
        "tool": "pcap-summary", "counters": dict(sorted(counts.items())),
        "protocols": dict(sorted(protocols.items())), "directional_flow_count": len(flows),
        "top_flows": [{"source_ip": k[0], "source_port": k[1], "destination_ip": k[2],
                       "destination_port": k[3], "protocol": k[4], "packets": value}
                      for k, value in sorted(flows.items(), key=lambda item: (-item[1], item[0]))[:20]],
        "limitations": ["Classic PCAP Ethernet/IPv4 only; unsupported traffic is counted.",
                        "No reassembly, payload decoding, checksum verification or attack detection.",
                        "Port numbers do not prove application protocol. Flows are directional."],
    }
