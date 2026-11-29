"""Pruebas del modulo auth (A07:2021) con unittest de la stdlib (NO pytest).

Incluye:
  - Unitarias de las funciones puras (parse_set_cookie_flags, deteccion de
    bloqueo, conteo de intentos, enumeracion y redaccion de secretos).
  - Integracion OFFLINE contra un servidor FALSO (http.server) en 127.0.0.1 que
    emula un login DVWA SIN bloqueo, con Set-Cookie inseguro y respuestas
    distinguibles por usuario, ejecutando el modulo REAL run(...).

No depende de red externa ni de Docker.
"""

import http.server
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.core import evidence
from src.exploit import auth

FAKE_TOKEN = "0123456789abcdef0123456789abcdef"

# Credencial valida del laboratorio falso (usuario que "existe").
VALID_USER = "admin"


# =============================================================================
# 1) Pruebas unitarias de funciones puras
# =============================================================================
class TestPureFunctions(unittest.TestCase):
    def test_parse_user_token(self):
        html = '<input type="hidden" name="user_token" value="%s" />' % FAKE_TOKEN
        self.assertEqual(auth.parse_user_token(html), FAKE_TOKEN)
        self.assertIsNone(auth.parse_user_token("<form></form>"))
        self.assertIsNone(auth.parse_user_token(None))

    def test_parse_set_cookie_insecure(self):
        flags = auth.parse_set_cookie_flags("PHPSESSID=abc123; path=/")
        self.assertEqual(flags["name"], "PHPSESSID")
        self.assertFalse(flags["has_httponly"])
        self.assertFalse(flags["has_secure"])
        self.assertIsNone(flags["samesite"])

    def test_parse_set_cookie_secure(self):
        flags = auth.parse_set_cookie_flags(
            "SID=xyz; Path=/; HttpOnly; Secure; SameSite=Strict")
        self.assertEqual(flags["name"], "SID")
        self.assertTrue(flags["has_httponly"])
        self.assertTrue(flags["has_secure"])
        self.assertEqual(flags["samesite"], "Strict")

    def test_parse_set_cookie_empty(self):
        flags = auth.parse_set_cookie_flags("")
        self.assertIsNone(flags["name"])
        self.assertEqual(
            auth.missing_cookie_flags(flags), ["HttpOnly", "Secure", "SameSite"])

    def test_missing_cookie_flags(self):
        insecure = auth.parse_set_cookie_flags("PHPSESSID=abc; path=/")
        self.assertEqual(
            auth.missing_cookie_flags(insecure), ["HttpOnly", "Secure", "SameSite"])
        secure = auth.parse_set_cookie_flags(
            "SID=x; HttpOnly; Secure; SameSite=Lax")
        self.assertEqual(auth.missing_cookie_flags(secure), [])

    def test_is_lockout_response(self):
        self.assertTrue(auth.is_lockout_response(429, "ok"))
        self.assertTrue(auth.is_lockout_response(403, ""))
        self.assertTrue(auth.is_lockout_response(200, "Too many failed attempts"))
        self.assertTrue(auth.is_lockout_response(200, "Cuenta bloqueada temporalmente"))
        self.assertFalse(auth.is_lockout_response(200, "Login failed"))

    def test_count_admitted_attempts(self):
        # Ningun bloqueo -> se admiten todos.
        self.assertEqual(auth.count_admitted_attempts([False, False, False]), 3)
        # Bloqueo en el tercero -> solo 2 admitidos.
        self.assertEqual(auth.count_admitted_attempts([False, False, True, False]), 2)
        # Bloqueo inmediato.
        self.assertEqual(auth.count_admitted_attempts([True, False]), 0)
        self.assertEqual(auth.count_admitted_attempts([]), 0)

    def test_responses_differ(self):
        # Mismo contenido salvo el token dinamico -> NO difieren.
        a = '<p>Login failed</p><input name="user_token" value="AAA">'
        b = '<p>Login failed</p><input name="user_token" value="BBB">'
        self.assertFalse(auth.responses_differ(a, b))
        # Mensajes distintos -> difieren (enumeracion posible).
        c = '<p>Password incorrect</p><input name="user_token" value="AAA">'
        d = '<p>User does not exist</p><input name="user_token" value="BBB">'
        self.assertTrue(auth.responses_differ(c, d))

    def test_redact_secret_never_plaintext(self):
        self.assertNotIn("password", auth.redact_secret("password"))
        self.assertIn("len=8", auth.redact_secret("password"))
        self.assertIn("vacio", auth.redact_secret(""))

    def test_redact_set_cookie_hides_value(self):
        out = auth.redact_set_cookie("PHPSESSID=supersecret123; path=/; HttpOnly")
        self.assertNotIn("supersecret123", out)
        self.assertIn("PHPSESSID=[REDACTADO]", out)
        self.assertIn("HttpOnly", out)  # conserva los atributos


# =============================================================================
# 2) Servidor FALSO que emula un login sin bloqueo (solo 127.0.0.1)
# =============================================================================
def _login_page(message=""):
    extra = ("<p>%s</p>" % message) if message else ""
    return ('<html><form action="login.php" method="post">%s'
            '<input type="text" name="username">'
            '<input type="password" name="password">'
            '<input type="hidden" name="user_token" value="%s" />'
            '<input type="submit" name="Login" value="Login"></form></html>'
            % (extra, FAKE_TOKEN)).encode()


class _FakeLoginHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # silencio en los tests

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
        if urlparse(self.path).path == "/login.php":
            # Set-Cookie INSEGURO: sin HttpOnly, Secure ni SameSite.
            self._send(_login_page(),
                       headers={"Set-Cookie": "PHPSESSID=fakesessid123; path=/"})
        else:
            self._send(b"<html>not found</html>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        fields = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if urlparse(self.path).path != "/login.php":
            self._send(b"<html>not found</html>", status=404)
            return
        username = (fields.get("username") or [""])[0]
        # SIN bloqueo: siempre se procesa el intento (status 200, nunca 429).
        # Respuesta distinguible por usuario -> habilita enumeracion.
        if username == VALID_USER:
            self._send(_login_page("Password incorrect for user"))
        else:
            self._send(_login_page("Unknown user"))


# =============================================================================
# 3) Integracion OFFLINE: ejecuta el modulo REAL contra el servidor falso
# =============================================================================
class TestIntegrationOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeLoginHandler)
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
        results = auth.run(target, None)

        by_test = {r["test"]: r for r in results}
        self.assertEqual(set(by_test), {"no_lockout", "cookie_flags", "user_enum"})

        # (a) Sin bloqueo: se admiten todos los intentos -> vulnerable.
        no_lockout = by_test["no_lockout"]
        self.assertTrue(no_lockout["vulnerable"])
        self.assertEqual(no_lockout["cwe"], "CWE-307")
        self.assertEqual(no_lockout["attack"], "T1110")

        # (b) Cookie sin HttpOnly/Secure/SameSite -> vulnerable.
        cookie = by_test["cookie_flags"]
        self.assertTrue(cookie["vulnerable"])

        # (c) Respuestas distinguibles por usuario -> enumeracion posible.
        self.assertTrue(by_test["user_enum"]["vulnerable"])

        # Credenciales REDACTADAS: ninguna contrasena de laboratorio en claro.
        for r in results:
            blob = r["notes"] + r["request"] + r["response_excerpt"]
            for _user, password in auth.LOGIN_PAIRS:
                self.assertNotIn(password, blob)
            self.assertEqual(r["owasp"], "A07:2021")
            self.assertTrue(Path(r["file"]).is_file())

        # El valor real de la cookie de sesion no aparece en claro en la evidencia.
        self.assertNotIn("fakesessid123", cookie["notes"] + cookie["response_excerpt"])

    def test_lab_unreachable_is_clean(self):
        # Puerto cerrado -> run debe terminar limpio (sin excepcion) y sin evidencia.
        results = auth.run("http://127.0.0.1:1", None)
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
