"""Modulo de RECONOCIMIENTO del objetivo (MITRE ATT&CK T1595 Active Scanning).

Descubre endpoints HTTP de un laboratorio DVWA propio en localhost a partir de
una WORDLIST pequena y fija (T1595.003 Wordlist Scanning). Usa UNICAMENTE la
biblioteca estandar de Python 3. No explota nada: solo clasifica rutas como
descubiertas o ausentes segun el codigo de estado.

Contrato de modulo:
    NAME, DESCRIPTION, run(target, options, http=None)

El CLI (src/cli.py) solo captura NotImplementedError; por eso cualquier otro
fallo (laboratorio inaccesible, error inesperado) se gestiona dentro de este
modulo y termina de forma limpia, sin propagar excepciones.
"""

import http.cookiejar
import time
import urllib.error
import urllib.parse
import urllib.request

from src.core import evidence

NAME = "recon"
DESCRIPTION = "Reconocimiento del objetivo (T1595 Active Scanning)"

# --- Constantes de configuracion (reproducibilidad: sin aleatoriedad) --------
TIMEOUT = 10  # timeout de peticiones (segundos)

# WORDLIST pequena, fija y documentada. Rutas tipicas de DVWA que se consultan
# con GET. Se acota deliberadamente para NO hacer fuerza bruta masiva: es
# descubrimiento dirigido (T1595.003 Wordlist Scanning), no enumeracion ciega.
WORDLIST = (
    "login.php",
    "index.php",
    "setup.php",
    "security.php",
    "instructions.php",
    "robots.txt",
    "vulnerabilities/sqli/",
    "vulnerabilities/brute/",
    "vulnerabilities/exec/",
    "vulnerabilities/xss_r/",
)

# Un endpoint se considera DESCUBIERTO si el status pertenece a este conjunto.
# 404 (y errores de red) significan ausente. 403 cuenta como descubierto porque
# revela que el recurso existe aunque este protegido.
DISCOVERED_STATUSES = (200, 301, 302, 403)


class LabUnreachable(Exception):
    """El laboratorio no es accesible (conexion rechazada / timeout / URLError)."""


# =============================================================================
# Funciones PURAS y testeables (sin red, sin efectos secundarios)
# =============================================================================
def is_discovered(status):
    """True si un codigo de estado indica que el recurso existe (no 404)."""
    return status in DISCOVERED_STATUSES


def build_url(base, path):
    """Compone la URL de una ruta de la wordlist sobre la base del objetivo."""
    return base.rstrip("/") + "/" + path.lstrip("/")


def summarize(findings):
    """Resume la lista de hallazgos [(path, status, discovered)] a texto.

    Funcion pura: produce las notas de evidencia de forma determinista.
    """
    discovered = [(p, s) for p, s, ok in findings if ok]
    parts = ["%s (%d)" % (p, s) for p, s in discovered]
    return "descubiertas=%d/%d: %s" % (
        len(discovered), len(findings), ", ".join(parts) if parts else "ninguna"
    )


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
    """Transporte HTTP ligero con cookiejar y timeouts. No sigue redirecciones
    automaticamente a nivel de clasificacion: el reconocimiento necesita ver el
    301/302 crudo, asi que se consulta el status directamente."""

    def __init__(self, allowed_host, timeout=TIMEOUT):
        self.allowed_host = allowed_host
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        # No redirect handler que siga saltos: queremos el 301/302 literal.
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            _NoRedirect(),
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
            # 403/404/etc. son respuestas validas para clasificar.
            body = exc.read()
            status = exc.code
            headers = exc.headers
        except urllib.error.URLError as exc:
            raise LabUnreachable(str(exc)) from exc
        except (ConnectionError, TimeoutError, OSError) as exc:
            raise LabUnreachable(str(exc)) from exc
        return status, headers, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """No sigue redirecciones: devuelve el 301/302 para poder clasificarlo."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# =============================================================================
# Punto de entrada del modulo
# =============================================================================
def run(target, options, http=None):
    """Recorre la WORDLIST con GET y clasifica cada ruta como descubierta o no.

    Genera UNA evidencia de descubrimiento (vulnerable=False) con la lista de
    rutas descubiertas y sus codigos. Devuelve la lista de evidencias generadas.
    """
    base = target.rstrip("/")
    allowed_host = urllib.parse.urlparse(base).hostname
    root = getattr(options, "evidence_root", None) if options is not None else None
    client = http if http is not None else HttpClient(allowed_host)
    results = []
    findings = []

    try:
        for path in WORDLIST:
            url = build_url(base, path)
            try:
                status, _, _ = client.get(url)
            except LabUnreachable as exc:
                # El primer fallo de red aborta: el laboratorio no responde.
                if not findings:
                    print("[ERROR] laboratorio no accesible: " + str(exc))
                    return results
                # Si ya habia respuestas, una ruta puntual que falla se marca ausente.
                status = 0
            ok = is_discovered(status)
            findings.append((path, status, ok))
            print("[%s] %s -> %d (%s)" % (
                NAME, path, status, "descubierta" if ok else "ausente"))
            time.sleep(0)  # punto de cesion; sin retardo artificial
    except LabUnreachable as exc:
        print("[ERROR] laboratorio no accesible: " + str(exc))
        return results
    except Exception as exc:  # Nunca propagar: el CLI solo captura NotImplementedError.
        print("[ERROR] fallo inesperado durante el reconocimiento: " + str(exc))
        return results

    notes = summarize(findings)
    discovered_paths = [p for p, _, ok in findings if ok]
    results.append(evidence.record(
        module=NAME, test="recon_endpoints", target=base,
        owasp="N/A", cwe="N/A", attack="T1595",
        vulnerable=False,  # descubrimiento, NO vulnerabilidad
        request="GET x%d rutas de la wordlist" % len(findings),
        response_body="rutas descubiertas: " + ", ".join(discovered_paths),
        notes=notes,
        root=root,
    ))
    print("[%s] %s" % (NAME, notes))
    return results
