import ipaddress

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
    "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip) -> bool:
    """RFC1918/loopback/link-local/CGNAT. (ipaddress.is_private also flags documentation ranges, which we treat as external.)"""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(a in n for n in INTERNAL_NETS if n.version == a.version)
