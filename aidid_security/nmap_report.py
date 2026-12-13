"""Read existing Nmap XML; never invoke Nmap or retrieve external resources."""

from xml.parsers import expat

REVIEW_PORTS = {
    ("tcp", 21): "Review FTP authentication and transport protection.",
    ("tcp", 23): "Review Telnet exposure; prefer an encrypted management protocol.",
    ("tcp", 445): "Review SMB exposure, authentication and segmentation.",
    ("tcp", 3389): "Review RDP reachability, MFA and network restrictions.",
    ("tcp", 5900): "Review remote desktop reachability and authentication.",
    ("tcp", 5985): "Review WinRM transport configuration and access controls.",
}


def analyze(data: bytes) -> dict:
    if len(data) > 20 * 1024 * 1024:
        raise ValueError("Nmap XML exceeds 20 MiB")
    parser = expat.ParserCreate()
    stack = []
    hosts = []
    host = None
    port = None
    scanner = None
    completed = False

    def reject(*args):
        raise ValueError("XML entities and external DTDs are not supported")

    def doctype(name, system_id, public_id, internal):
        # Nmap commonly includes a bare <!DOCTYPE nmaprun>.
        if name != "nmaprun" or system_id or public_id or internal:
            reject()

    def start(name, attrs):
        nonlocal host, port, scanner, completed
        stack.append(name)
        if len(stack) > 64:
            raise ValueError("XML nesting exceeds 64 levels")
        path = tuple(stack)
        if len(stack) == 1:
            if name != "nmaprun" or attrs.get("scanner") != "nmap":
                raise ValueError("expected an nmaprun root with scanner='nmap'")
            scanner = attrs.get("version", "unknown")
        elif path == ("nmaprun", "host"):
            host = {"status": "unknown", "addresses": [], "hostnames": [], "open_ports": []}
        elif path == ("nmaprun", "host", "status"):
            host["status"] = attrs.get("state", "unknown")
        elif path == ("nmaprun", "host", "address"):
            host["addresses"].append({"address": attrs.get("addr"), "type": attrs.get("addrtype")})
        elif path == ("nmaprun", "host", "hostnames", "hostname"):
            host["hostnames"].append(attrs.get("name", ""))
        elif path == ("nmaprun", "host", "ports", "port"):
            number = int(attrs["portid"])
            if not 0 <= number <= 65535 or attrs.get("protocol") not in ("tcp", "udp", "sctp", "ip"):
                raise ValueError("invalid Nmap port or protocol")
            port = {"port": number, "protocol": attrs["protocol"], "state": "unknown", "service": {}}
        elif path == ("nmaprun", "host", "ports", "port", "state"):
            port["state"] = attrs.get("state", "unknown")
        elif path == ("nmaprun", "host", "ports", "port", "service"):
            port["service"] = {key: attrs[key] for key in (
                "name", "product", "version", "tunnel", "method", "conf") if key in attrs}
        elif path == ("nmaprun", "runstats", "finished"):
            completed = attrs.get("exit") == "success"

    def end(name):
        nonlocal host, port
        path = tuple(stack)
        if path == ("nmaprun", "host", "ports", "port"):
            if port["state"] == "open":
                port["review_note"] = REVIEW_PORTS.get(
                    (port["protocol"], port["port"]),
                    "Confirm this service is intended and restrict reachability as appropriate.")
                host["open_ports"].append(port)
            port = None
        elif path == ("nmaprun", "host"):
            hosts.append(host)
            host = None
        stack.pop()

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.StartDoctypeDeclHandler = doctype
    parser.EntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
    except (expat.ExpatError, KeyError) as exc:
        raise ValueError(f"invalid Nmap XML: {exc}") from exc
    return {
        "tool": "nmap-report", "scanner_version": scanner,
        "scan_completed_successfully": completed, "hosts": hosts,
        "open_port_count": sum(len(h["open_ports"]) for h in hosts),
        "interpretation": "Open ports and service labels are observations, not verified vulnerabilities. Unlisted states are not reported as open.",
    }


def compare(before: bytes, after: bytes) -> dict:
    old, new = analyze(before), analyze(after)
    if not old["scan_completed_successfully"] or not new["scan_completed_successfully"]:
        raise ValueError("both scans must include runstats/finished exit='success' for comparison")

    def inventory(report):
        result = {}
        for host in report["hosts"]:
            addresses = sorted(a["address"] for a in host["addresses"]
                               if a["type"] in ("ipv4", "ipv6") and a["address"])
            if not addresses:
                raise ValueError("each compared host needs an IPv4 or IPv6 address")
            # Stable IP addresses, not mutable hostnames, identify observations.
            for address in addresses:
                for port in host["open_ports"]:
                    key = (address, port["protocol"], port["port"])
                    if key in result:
                        raise ValueError("duplicate host/port observations in scan")
                    result[key] = port["service"]
        return result

    first, second = inventory(old), inventory(new)

    def row(key):
        return {"address": key[0], "protocol": key[1], "port": key[2]}

    return {
        "tool": "nmap-diff",
        "newly_observed_open": [row(k) for k in sorted(second.keys() - first.keys())],
        "no_longer_observed_open": [row(k) for k in sorted(first.keys() - second.keys())],
        "service_label_changes": [dict(row(k), before=first[k], after=second[k])
                                  for k in sorted(first.keys() & second.keys()) if first[k] != second[k]],
        "interpretation": "Compare equivalent targets, port ranges and scan methods. Absence may mean unscanned, filtered or offline; it does not prove closure. Service labels do not prove patch status.",
    }
