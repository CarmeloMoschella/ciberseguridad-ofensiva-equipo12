"""Pruebas de los modulos de RECONOCIMIENTO (T1595) y ESCANEO (T1046).

Usa unittest de la stdlib (NO pytest). Incluye:
  - Unitarias de las funciones puras de recon y scan.
  - Integracion OFFLINE contra un servidor FALSO (http.server) en 127.0.0.1
    (puerto efimero) que emula un DVWA minimo, ejecutando los run(...) REALES.

La evidencia se escribe en un directorio temporal que se limpia en tearDown,
de modo que NO queda evidencia residual en el worktree.
"""

import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlparse

from src.core import evidence
from src.recon import recon
from src.scan import scan

SERVER_BANNER = "Apache/2.4.58 (Debian)"

# Rutas que el servidor falso considera existentes y su status asociado.
# El resto de la wordlist devuelve 404 (ausente).
PRESENT = {
    "/login.php": 200,
    "/index.php": 200,
    "/robots.txt": 200,
    "/vulnerabilities/sqli/": 200,
    "/setup.php": 301,
    "/security.php": 403,
}

DVWA_HTML = (b"<html><head><title>Damn Vulnerable Web Application (DVWA)</title></head>"
             b"<body><form name='Login'></form></body></html>")


# =============================================================================
# 1) Unitarias de funciones puras
# =============================================================================
class TestReconPure(unittest.TestCase):
    def test_is_discovered(self):
        for code in (200, 301, 302, 401, 403):
            self.assertTrue(recon.is_discovered(code))
        for code in (404, 0, 500, 503):
            self.assertFalse(recon.is_discovered(code))

    def test_build_url(self):
        self.assertEqual(
            recon.build_url("http://127.0.0.1:4280/", "login.php"),
            "http://127.0.0.1:4280/login.php")
        self.assertEqual(
            recon.build_url("http://127.0.0.1:4280", "/vulnerabilities/sqli/"),
            "http://127.0.0.1:4280/vulnerabilities/sqli/")

    def test_summarize(self):
        findings = [("login.php", 200, True), ("x.php", 404, False),
                    ("security.php", 403, True)]
        out = recon.summarize(findings)
        self.assertIn("descubiertas=2/3", out)
        self.assertIn("login.php (200)", out)
        self.assertIn("security.php (403)", out)
        self.assertNotIn("x.php", out)

    def test_summarize_none(self):
        self.assertIn("ninguna", recon.summarize([("x", 404, False)]))


class TestScanPure(unittest.TestCase):
    def test_parse_server_header(self):
        self.assertEqual(scan.parse_server_header({"Server": "nginx"}), "nginx")
        self.assertEqual(scan.parse_server_header({}), "desconocido")
        self.assertEqual(scan.parse_server_header(None), "desconocido")

    def test_looks_like_dvwa(self):
        self.assertTrue(scan.looks_like_dvwa("<title>DVWA</title>"))
        self.assertTrue(scan.looks_like_dvwa("damn vulnerable web app (dvwa)"))
        self.assertFalse(scan.looks_like_dvwa("<h1>Apache default</h1>"))
        self.assertFalse(scan.looks_like_dvwa(""))

    def test_has_php_session(self):
        self.assertTrue(scan.has_php_session({"Set-Cookie": "PHPSESSID=abc; path=/"}))
        self.assertFalse(scan.has_php_session({"Set-Cookie": "other=1"}))
        self.assertFalse(scan.has_php_session(None))

    def test_summarize(self):
        out = scan.summarize("Apache", True, True)
        self.assertIn("server=Apache", out)
        self.assertIn("DVWA", out)
        self.assertIn("PHPSESSID", out)
        self.assertIn("sin pistas", scan.summarize("x", False, False))


# =============================================================================
# 2) Servidor FALSO (solo 127.0.0.1, puerto efimero)
# =============================================================================
class _FakeDVWAHandler(http.server.BaseHTTPRequestHandler):
    # send_response emite la cabecera Server a partir de estos atributos; los
    # fijamos para simular un banner realista (en lugar del de BaseHTTP).
    server_version = SERVER_BANNER
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER_BANNER

    def do_GET(self):
        path = urlparse(self.path).path
        status = PRESENT.get(path)
        if status is None:
            self.send_response(404)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(status)
        if status in (301, 302):
            self.send_header("Location", "/index.php")
        if path == "/login.php":
            self.send_header("Set-Cookie", "PHPSESSID=fakesessid123; path=/")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        body = DVWA_HTML if path == "/login.php" else b"<html>ok</html>"
        if status in (301, 302):
            body = b""
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


# =============================================================================
# 3) Integracion OFFLINE: ejecuta los modulos REALES contra el servidor falso
# =============================================================================
class TestIntegrationOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeDVWAHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_root = evidence.EVIDENCE_ROOT
        evidence.EVIDENCE_ROOT = Path(self._tmp.name)

    def tearDown(self):
        evidence.EVIDENCE_ROOT = self._orig_root
        self._tmp.cleanup()

    def _target(self):
        return "http://127.0.0.1:%d" % self.port

    def test_recon_discovers_endpoints(self):
        results = recon.run(self._target(), None)
        self.assertEqual(len(results), 1)
        entry = results[0]
        self.assertEqual(entry["test"], "recon_endpoints")
        self.assertEqual(entry["attack"], "T1595")
        self.assertEqual(entry["owasp"], "N/A")
        self.assertEqual(entry["cwe"], "N/A")
        self.assertFalse(entry["vulnerable"])  # descubrimiento, no vulnerabilidad
        # Rutas presentes descubiertas (incl. 301 y 403), ausentes no.
        self.assertIn("login.php (200)", entry["notes"])
        self.assertIn("setup.php (301)", entry["notes"])
        self.assertIn("security.php (403)", entry["notes"])
        self.assertIn("vulnerabilities/sqli/ (200)", entry["notes"])
        self.assertIn("instructions.php", "".join(recon.WORDLIST))  # estaba en la wordlist
        self.assertNotIn("instructions.php (", entry["notes"])      # pero ausente (404)
        self.assertIn("descubiertas=6/", entry["notes"])
        self.assertTrue(Path(entry["file"]).is_file())

    def test_scan_identifies_service(self):
        results = scan.run(self._target(), None)
        self.assertEqual(len(results), 1)
        entry = results[0]
        self.assertEqual(entry["test"], "scan_service")
        self.assertEqual(entry["attack"], "T1046")
        self.assertEqual(entry["owasp"], "N/A")
        self.assertFalse(entry["vulnerable"])
        self.assertIn(SERVER_BANNER, entry["notes"])
        self.assertIn("DVWA", entry["notes"])
        self.assertIn("PHPSESSID", entry["notes"])
        self.assertTrue(Path(entry["file"]).is_file())

    def test_recon_lab_unreachable_is_clean(self):
        results = recon.run("http://127.0.0.1:1", None)
        self.assertEqual(results, [])

    def test_scan_lab_unreachable_is_clean(self):
        results = scan.run("http://127.0.0.1:1", None)
        self.assertEqual(results, [])

# =============================================================================
# 4) Casos limite de scan: cookie en una redireccion y status de error
# =============================================================================
class _ScanEdgeHandler(http.server.BaseHTTPRequestHandler):
    mode = "redirect"  # "redirect" o "error"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", extra=()):
        self.send_response(status)
        for key, value in extra:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if self.mode == "error":
            self._send(500)
        elif path == "/login.php":
            self._send(302, extra=(("Location", "/setup.php"),
                                   ("Set-Cookie", "PHPSESSID=abc; path=/")))
        else:
            self._send(200, b"<title>DVWA setup</title>")


class TestScanEdgeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _ScanEdgeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_root = evidence.EVIDENCE_ROOT
        evidence.EVIDENCE_ROOT = Path(self._tmp.name)

    def tearDown(self):
        evidence.EVIDENCE_ROOT = self._orig_root
        self._tmp.cleanup()

    def _target(self):
        return "http://127.0.0.1:%d" % self.port

    def test_php_session_detected_through_redirect(self):
        _ScanEdgeHandler.mode = "redirect"
        entry = scan.run(self._target(), None)[0]
        self.assertIn("PHPSESSID", entry["notes"])
        self.assertIn("status=200", entry["notes"])

    def test_error_status_is_reported(self):
        _ScanEdgeHandler.mode = "error"
        entry = scan.run(self._target(), None)[0]
        self.assertIn("status=500", entry["notes"])

if __name__ == "__main__":
    unittest.main()
