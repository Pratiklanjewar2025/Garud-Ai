"""Bounded Ethernet/IPv4 PCAP metadata parser. No HTTPS decryption claims."""
import ipaddress
import struct
from datetime import datetime, timezone

MAX_PCAP_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 4000


def _dns_name(payload: bytes):
    if len(payload) < 12 or payload[2] & 0x80 or not struct.unpack_from("!H", payload, 4)[0]:
        return None
    offset, labels = 12, []
    for _ in range(32):
        if offset >= len(payload):
            return None
        length = payload[offset]
        offset += 1
        if not length:
            break
        if length & 0xc0 or length > 63 or offset + length > len(payload):
            return None
        labels.append(payload[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels)[:253] or None


def parse_pcap(raw: bytes):
    if len(raw) > MAX_PCAP_BYTES or len(raw) < 24:
        raise ValueError("PCAP size outside budget")
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("Unsupported PCAP format")
    if struct.unpack_from(endian + "I", raw, 20)[0] != 1:
        raise ValueError("Only Ethernet PCAP is supported")
    offset, records, gaps = 24, [], []
    for _ in range(MAX_PACKETS):
        if offset == len(raw):
            break
        if offset + 16 > len(raw):
            gaps.append("Truncated PCAP record")
            break
        seconds, micros, included, _ = struct.unpack_from(endian + "IIII", raw, offset)
        offset += 16
        if included > 65535 or offset + included > len(raw):
            gaps.append("Invalid or truncated PCAP packet")
            break
        frame = raw[offset:offset + included]
        offset += included
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue
        ip = frame[14:]
        header = (ip[0] & 15) * 4
        if ip[0] >> 4 != 4 or header < 20 or len(ip) < header + 4:
            continue
        # A non-initial fragment has no transport header at this offset.
        if struct.unpack_from("!H", ip, 6)[0] & 0x1fff:
            continue
        proto = ip[9]
        if proto not in (6, 17):
            continue
        destination = str(ipaddress.IPv4Address(ip[16:20]))
        port = struct.unpack_from("!H", ip, header + 2)[0]
        if proto == 6:
            if len(ip) < header + 20:
                continue
            transport_header = (ip[header + 12] >> 4) * 4
            if transport_header < 20 or len(ip) < header + transport_header:
                continue
        else:
            if len(ip) < header + 8:
                continue
            transport_header = 8
        payload = ip[header + transport_header:]
        dns = _dns_name(payload) if proto == 17 and port == 53 else None
        protocol = "DNS" if dns else "TLS" if proto == 6 and port == 443 else "TCP" if proto == 6 else "UDP"
        http = {}
        if proto == 6 and port == 80:
            first = payload.split(b"\r\n", 1)[0].decode("ascii", "replace")
            parts = first.split(" ")
            if len(parts) == 3 and parts[0] in ("GET", "POST", "HEAD", "PUT", "DELETE") and parts[1].startswith("/"):
                protocol, http = "HTTP", {"method": parts[0], "path": parts[1][:256]}
        timestamp = datetime.fromtimestamp(seconds + micros / 1_000_000, timezone.utc).isoformat()
        if len(records) < 1000:
            records.append({"timestamp": timestamp, "protocol": protocol, "destination_ip": destination,
                            "destination_port": port, "dns_name": dns, "http_metadata": http})
        elif "Network observation count budget reached" not in gaps:
            gaps.append("Network observation count budget reached")
    else:
        gaps.append("PCAP packet count budget reached")
    return records, gaps
