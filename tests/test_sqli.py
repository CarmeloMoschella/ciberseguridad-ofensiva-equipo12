"""Pruebas del modulo SQLi (A03:2021) con unittest de la stdlib (NO pytest).

Incluye:
  - Unitarias de las funciones puras.
  - Integracion OFFLINE contra un servidor FALSO (http.server) en 127.0.0.1 que
    emula el contrato de DVWA, ejecutando el modulo REAL run(...).

No depende de red externa ni de Docker.
"""

import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.core import evidence
from src.exploit import sqli

# -----------------------------------------------------------------------------
# Datos de ejemplo del laboratorio falso
# -----------------------------------------------------------------------------
FAKE_TOKEN = "0123456789abcdef0123456789abcdef"
FAKE_SLEEP = 1.5  # sleep corto del handler temporal (test rapido pero sobre el umbral)

# Credenciales de ejemplo (usuario, hash) que "vuelca" el vector UNION.
DUMP_USERS = [
    ("admin", "5f4dcc3b5aa765d61d8327deb882cf99"),
    ("gordonb", "e99a18c428cb38d5f260853678922e03"),
]
FULL_HASHES = [h for _, h in DUMP_USERS]


# =============================================================================
# 1) Pruebas unitarias de funciones puras
# =============================================================================
class TestPureFunctions(unittest.TestCase):
    def test_parse_user_token_present(self):
        html = '<input type="hidden" name="user_token" value="%s" />' % FAKE_TOKEN
        self.assertEqual(sqli.parse_user_token(html), FAKE_TOKEN)

    def test_parse_user_token_absent(self):
        self.assertIsNone(sqli.parse_user_token("<form></form>"))
        self.assertIsNone(sqli.parse_user_token(""))
        self.assertIsNone(sqli.parse_user_token(None))

    def test_parse_user_token_attribute_order(self):
        html = "<input value='%s' name='user_token' type='hidden'>" % FAKE_TOKEN
        self.assertEqual(sqli.parse_user_token(html), FAKE_TOKEN)

    def test_build_sqli_url_encoding(self):
        url = sqli.build_sqli_url("http://127.0.0.1:8080/vulnerabilities/sqli", "1' OR '1'='1' -- ")
        parsed = urlparse(url)
        self.assertEqual(parsed.path, "/vulnerabilities/sqli/")
        qs = parse_qs(parsed.query, keep_blank_values=True)
        self.assertEqual(qs["id"], ["1' OR '1'='1' -- "])
        self.assertEqual(qs["Submit"], ["Submit"])
        # Las comillas y espacios deben ir escapados (no crudos) en la query.
        self.assertNotIn("'", parsed.query)
        self.assertNotIn(" ", parsed.query)

    def test_count_result_rows(self):
        self.assertEqual(sqli.count_result_rows("sin filas"), 0)
        self.assertEqual(sqli.count_result_rows("First name: admin<br>Surname: admin"), 1)
        many = "".join("First name: u%d<br>Surname: s%d\n" % (i, i) for i in range(4))
        self.assertEqual(sqli.count_result_rows(many), 4)

    def test_exceeds_time_threshold(self):
        # Por debajo del umbral (extra 0.5 < 1.0).
        self.assertFalse(sqli.exceeds_time_threshold(10.5, 10.0, 3, 2.0))
        # Justo en el margen (extra = 1.0).
        self.assertTrue(sqli.exceeds_time_threshold(11.0, 10.0, 3, 2.0))
        # Por encima (extra 2.9).
        self.assertTrue(sqli.exceeds_time_threshold(12.9, 10.0, 3, 2.0))

    def test_looks_like_login(self):
        self.assertTrue(sqli.looks_like_login("<p>hola</p>", "http://x/login.php"))
        self.assertTrue(sqli.looks_like_login('<input name="Login" value="Login">', ""))
        self.assertFalse(sqli.looks_like_login("<h1>Welcome</h1>", "http://x/index.php"))

    def test_redact_dump_no_full_hash(self):
        out = sqli.redact_dump(DUMP_USERS)
        for _, full in DUMP_USERS:
            self.assertNotIn(full, out)          # nunca el hash completo
            self.assertIn(full[:6], out)         # si el prefijo corto
        self.assertIn("admin", out)
        self.assertIn("…", out)             # marcador de truncado


# =============================================================================
# 2) Servidor FALSO que emula el contrato de DVWA (solo 127.0.0.1)
# =============================================================================
def _page_with_token():
    return ('<html><form action="" method="post">'
            '<input type="hidden" name="user_token" value="%s" /></form></html>' % FAKE_TOKEN).encode()


def _login_form_page():
    return (b'<html><form action="login.php" method="post">'
            b'<input type="text" name="username">'
            b'<input type="password" name="password">'
            b'<input type="hidden" name="user_token" value="' + FAKE_TOKEN.encode() + b'" />'
            b'<input type="submit" name="Login" value="Login"></form></html>')


class _FakeDVWAHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # silencio en los tests

    def _cookies(self):
        raw = self.headers.get("Cookie", "")
        jar = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                jar[k] = v
        return jar

    def _send(self, body, status=200, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/login.php":
            self._send(_login_form_page(), headers={"Set-Cookie": "PHPSESSID=fakesessid123; path=/"})
        elif path == "/index.php":
            self._send(b"<html><h1>Welcome to DVWA</h1><a href='logout.php'>Logout</a></html>")
        elif path == "/security.php":
            self._send(_page_with_token())
        elif path == "/vulnerabilities/sqli/":
            self._handle_sqli(parsed)
        else:
            self._send(b"<html>not found</html>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        fields = parse_qs(body, keep_blank_values=True)
        path = urlparse(self.path).path
        if path == "/login.php":
            ok = (fields.get("username") == ["admin"]
                  and fields.get("password") == ["password"]
                  and fields.get("user_token") == [FAKE_TOKEN])
            if ok:
                # Redireccion al indice (mismo host): ejercita el redirect handler.
                self._send(b"", status=302, headers={"Location": "/index.php"})
            else:
                self._send(_login_form_page())
        elif path == "/security.php":
            self._send(_page_with_token(), headers={"Set-Cookie": "security=low; path=/"})
        else:
            self._send(b"<html>not found</html>", status=404)

    def _handle_sqli(self, parsed):
        cookies = self._cookies()
        if cookies.get("security") != "low":
            self._send(b"<html>Please set security to low</html>")
            return
        qs = parse_qs(parsed.query, keep_blank_values=True)
        payload = (qs.get("id") or [""])[0]

        if "UNION SELECT" in payload:
            rows = "".join(
                "<pre>ID: x<br />First name: %s<br />Surname: %s</pre>" % (u, h)
                for u, h in DUMP_USERS
            )
            self._send(("<html>%s</html>" % rows).encode())
        elif "SLEEP" in payload:
            import time
            time.sleep(FAKE_SLEEP)
            self._send(b"<html><pre>ID: 1<br />First name: admin<br />Surname: admin</pre></html>")
        elif "OR '1'='1'" in payload:
            rows = "".join(
                "<pre>ID: x<br />First name: user%d<br />Surname: surname%d</pre>" % (i, i)
                for i in range(5)
            )
            self._send(("<html>%s</html>" % rows).encode())
        else:  # baseline id=1 -> una fila
            self._send(b"<html><pre>ID: 1<br />First name: admin<br />Surname: admin</pre></html>")


# =============================================================================
# 3) Integracion OFFLINE: ejecuta el modulo REAL contra el servidor falso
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
        # Evidencia en un directorio temporal: no ensucia el repo.
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_root = evidence.EVIDENCE_ROOT
        evidence.EVIDENCE_ROOT = Path(self._tmp.name)

    def tearDown(self):
        evidence.EVIDENCE_ROOT = self._orig_root
        self._tmp.cleanup()

    def test_full_run(self):
        target = "http://127.0.0.1:%d" % self.port
        results = sqli.run(target, None)

        # Una evidencia por vector.
        by_test = {r["test"]: r for r in results}
        self.assertEqual(set(by_test), {"boolean_or", "union_dump", "time_based"})

        # Vector booleano: vulnerable.
        self.assertTrue(by_test["boolean_or"]["vulnerable"])

        # Vector UNION: vulnerable, volcado redactado, SIN hash completo en la evidencia.
        union = by_test["union_dump"]
        self.assertTrue(union["vulnerable"])
        blob = union["notes"] + union["response_excerpt"]
        for full in FULL_HASHES:
            self.assertNotIn(full, blob)
        self.assertIn("5f4dcc", union["notes"])  # prefijo corto si aparece

        # Vector temporal: detectado y confirmado.
        self.assertTrue(by_test["time_based"]["vulnerable"])

        # Metadatos OWASP correctos y ficheros de evidencia realmente creados.
        for r in results:
            self.assertEqual(r["owasp"], "A03:2021")
            self.assertEqual(r["cwe"], "CWE-89")
            self.assertEqual(r["attack"], "T1190")
            self.assertTrue(Path(r["file"]).is_file())

    def test_lab_unreachable_is_clean(self):
        # Puerto cerrado -> run debe terminar limpio (sin excepcion) y sin evidencia.
        results = sqli.run("http://127.0.0.1:1", None)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
