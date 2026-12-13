"""Generate two synthetic packets locally; no interface access or traffic."""

import argparse
from ipaddress import IPv4Address
from pathlib import Path
import struct


def checksum(data: bytes) -> int:
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def sample_bytes(endian: str = "<", nano: bool = False) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    ethernet = bytes.fromhex("0200000000020200000000010800")
    # A valid empty UDP datagram. A zero UDP checksum is allowed for IPv4.
    udp = struct.pack("!HHHH", 53000, 53, 8, 0)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 64, 17, 0,
                               IPv4Address("192.0.2.10").packed, IPv4Address("198.51.100.53").packed))
    struct.pack_into("!H", ip, 10, checksum(bytes(ip)))
    udp_frame = ethernet + ip + udp
    # ARP frame has only an Ethernet header: unsupported by this analyzer.
    arp_frame = bytes.fromhex("ffffffffffff0200000000010806") + bytes(28)
    records = []
    for index, frame in enumerate((udp_frame, arp_frame)):
        records.append(struct.pack(endian + "IIII", 1797148800 + index, 0, len(frame), len(frame)) + frame)
    return header + b"".join(records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    # Avoid overwriting an existing capture.
    with args.output.open("xb") as stream:
        stream.write(sample_bytes())
    print(f"Created synthetic PCAP: {args.output}")


if __name__ == "__main__":
    main()
