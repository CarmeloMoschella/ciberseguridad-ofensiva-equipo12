"""Modulo de ESCANEO / identificacion de servicio (MITRE ATT&CK T1046).

Realiza una peticion al objetivo (DVWA propio en localhost) y extrae la cabecera
"Server" y pistas de tecnologia: presencia de la marca "DVWA" en el HTML y de la
cookie PHPSESSID en Set-Cookie. No explota nada. Usa UNICAMENTE la biblioteca
estandar de Python 3.

Contrato de modulo:
    NAME, DESCRIPTION, run(target, options, http=None)

El CLI (src/cli.py) solo captura NotImplementedError; cualquier otro fallo
(laboratorio inaccesible, error inesperado) se gestiona aqui y termina limpio.
"""

import http.cookiejar
import urllib.error
import urllib.parse
import urllib.request

from src.core import evidence

NAME = "scan"
DESCRIPTION = "Identificacion de servicio (T1046 Network Service Discovery)"

TIMEOUT = 10  # timeout de peticiones (segundos)

# Ruta por defecto que se consulta para identificar el servicio.
DEFAULT_PATH = "/login.php"


class LabUnreachable(Exception):
    """El laboratorio no es accesible (conexion rechazada / timeout / URLError)."""


# =============================================================================
# Funciones PURAS y testeables (sin red, sin efectos secundarios)
# =============================================================================
def parse_server_header(headers):
    """Devuelve el valor de la cabecera 'Server' o 'desconocido'.

    Acepta un objeto tipo email.message.Message (http.client) o un dict.
    """
    if headers is None:
        return "desconocido"
    getter = getattr(headers, "get", None)
    value = getter("Server") if callable(getter) else None
    value = (value or "").strip()
    return value or "desconocido"


def looks_like_dvwa(html):
    """True si el HTML contiene la marca 'DVWA' (insensible a mayusculas)."""
    if not html:
        return False
    return "dvwa" in html.lower()


def has_php_session(headers):
    """True si Set-Cookie anuncia una cookie PHPSESSID (pista de PHP)."""
    if headers is None:
        return False
    values = []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        values = get_all("Set-Cookie") or []
    else:
        getter = getattr(headers, "get", None)
        if callable(getter):
            one = getter("Set-Cookie")
            if one:
                values = [one]
    return any("phpsessid" in str(v).lower() for v in values)

def jar_has_php_session(jar):
    """True si el cookiejar guardo una cookie PHPSESSID (p. ej. puesta en un 302)."""
    if jar is None:
        return False
    return any(c.name.upper() == "PHPSESSID" for c in jar)

def summarize(server, is_dvwa, php, status=None):
    """Resume el servicio/tecnologia detectados de forma determinista (pura)."""
    tech = []
    if is_dvwa:
        tech.append("DVWA")
    if php:
        tech.append("PHP (PHPSESSID)")
    tech_txt = ", ".join(tech) if tech else "sin pistas de tecnologia"
    text = "server=%s; tecnologia=%s" % (server, tech_txt)
    if status is not None:
        text += "; status=%s" % status
    return text


# =============================================================================
# Cliente HTTP minimo (solo stdlib) con cookiejar y validacion de host
# =============================================================================
class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Defensa en profundidad: rechaza redirecciones que salgan del host autorizado."""

    def __init__(self, allowed_host):
        self.allowed_host = allowed_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        host = urllib.parse.urlparse(newurl).hostname
        if host != self.allowed_host:
            raise urllib.error.URLError("redireccion a host no autorizado: " + str(host))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class HttpClient:
    """Transporte HTTP ligero con cookiejar, timeouts y guardia de host."""

    def __init__(self, allowed_host, timeout=TIMEOUT):
        self.allowed_host = allowed_host
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            _SameHostRedirectHandler(allowed_host),
        )

    def _check_host(self, url):
        host = urllib.parse.urlparse(url).hostname
        if host != self.allowed_host:
            raise urllib.error.URLError("host no autorizado: " + str(host))

    def get(self, url, timeout=None):
        self._check_host(url)
        request = urllib.request.Request(url, method="GET")
        try:
            resp = self.opener.open(request, timeout=timeout or self.timeout)
            body = resp.read()
            status = getattr(resp, "status", None) or resp.getcode()
            headers = resp.headers
        except urllib.error.HTTPError as exc:
            body = exc.read()
            status = exc.code
            headers = exc.headers
        except urllib.error.URLError as exc:
            raise LabUnreachable(str(exc)) from exc
        except (ConnectionError, TimeoutError, OSError) as exc:
            raise LabUnreachable(str(exc)) from exc
        return status, headers, body


# =============================================================================
# Punto de entrada del modulo
# =============================================================================
def _decode(body):
    return body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else body


def run(target, options, http=None):
    """Hace una peticion y extrae servicio/tecnologia. Genera UNA evidencia
    (vulnerable=False) con lo detectado. Devuelve la lista de evidencias."""
    base = target.rstrip("/")
    allowed_host = urllib.parse.urlparse(base).hostname
    root = getattr(options, "evidence_root", None) if options is not None else None
    client = http if http is not None else HttpClient(allowed_host)
    results = []
    url = base + DEFAULT_PATH

    try:
        status, headers, body = client.get(url)
    except LabUnreachable as exc:
        print("[ERROR] laboratorio no accesible: " + str(exc))
        return results
    except Exception as exc:  # Nunca propagar: el CLI solo captura NotImplementedError.
        print("[ERROR] fallo inesperado durante el escaneo: " + str(exc))
        return results

    html = _decode(body)
    server = parse_server_header(headers)
    is_dvwa = looks_like_dvwa(html)
    php = has_php_session(headers) or jar_has_php_session(getattr(client, "jar", None))
    if status is None or status >= 400:
        print("[AVISO] %s respondio %s: la identificacion puede ser incompleta" % (url, status))
    notes = summarize(server, is_dvwa, php, status)

    results.append(evidence.record(
        module=NAME, test="scan_service", target=url,
        owasp="N/A", cwe="N/A", attack="T1046",
        vulnerable=False,  # identificacion de servicio, NO vulnerabilidad
        request="GET " + url,
        response_body="Status: %s | Server: %s | DVWA=%s | PHPSESSID=%s" % (status, server, is_dvwa, php),
        notes=notes,
        root=root,
    ))
    print("[%s] %s" % (NAME, notes))
    return results
