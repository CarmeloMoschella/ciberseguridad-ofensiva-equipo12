import ipaddress
from urllib.parse import urlparse

ALLOWED_HOSTS = ("127.0.0.1", "localhost")
ALLOWED_NETWORKS = (ipaddress.ip_network("127.0.0.1/32"),)


class TargetNotAllowed(Exception):
    pass


def validate_target(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise TargetNotAllowed("esquema no permitido: " + repr(parsed.scheme))
    host = parsed.hostname
    if not host:
        raise TargetNotAllowed("objetivo sin host")
    if host in ALLOWED_HOSTS:
        return parsed
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        raise TargetNotAllowed("host fuera de la lista permitida: " + host)
    if any(addr in net for net in ALLOWED_NETWORKS):
        return parsed
    raise TargetNotAllowed("host fuera de la lista permitida: " + host)
