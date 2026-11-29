"""Pruebas del modulo Broken Access Control / IDOR (A01:2021) con unittest.

Usa UNICAMENTE la stdlib (NO pytest). Incluye:
  - Unitarias de las funciones puras.
  - Integracion OFFLINE contra un servidor FALSO (http.server) en 127.0.0.1 que
    hace login del usuario A y expone GET /api/user/{id} devolviendo 200 con los
    datos de CUALQUIER id SIN verificar propiedad (vulnerable a IDOR), ejecutando
    el modulo REAL run(...).

No depende de red externa ni de Docker.
"""

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from src.core import evidence
from src.exploit import access

# -----------------------------------------------------------------------------
# Datos de ejemplo del laboratorio falso
# -----------------------------------------------------------------------------
FAKE_TOKEN = "0123456789abcdef0123456789abcdef"
FAKE_SESSION = "idorsessid999"

# Credenciales que ESPERA el servidor falso (literales, independientes del
# modulo: asi un parcheo de access.LOGIN_* en una prueba no mueve tambien al
# servidor). Deben coincidir con los valores por defecto del modulo.
EXPECT_USER = "userA"
EXPECT_PASS = "passwordA"

# Usuario A (sesion propia) = id 1. Los demas son usuarios ajenos (id 2..5).
USERS = {
    1: {"id": 1, "username": "userA", "email": "usera@lab.local", "password": "secretA"},
    2: {"id": 2, "username": "userB", "email": "userb@lab.local", "password": "secretB"},
    3: {"id": 3, "username": "userC", "email": "userc@lab.local", "password": "secretC"},
    4: {"id": 4, "username": "userD", "email": "userd@lab.local", "password": "secretD"},
    5: {"id": 5, "username": "admin", "email": "admin@lab.local", "password": "rootpass"},
}
# Datos sensibles de OTROS usuarios que NUNCA deben aparecer en la evidencia.
FOREIGN_SECRETS = [u["email"] for i, u in USERS.items() if i != 1]
FOREIGN_SECRETS += [u["password"] for i, u in USERS.items() if i != 1]


# =============================================================================
# 1) Pruebas unitarias de funciones puras
# =============================================================================
class TestPureFunctions(unittest.TestCase):
    def test_build_resource_url(self):
        url = access.build_resource_url("http://127.0.0.1:4280/", 3)
        self.assertEqual(url, "http://127.0.0.1:4280/api/user/3")

    def test_parse_user_token(self):
        html = '<input type="hidden" name="user_token" value="%s" />' % FAKE_TOKEN
        self.assertEqual(access.parse_user_token(html), FAKE_TOKEN)
        self.assertIsNone(access.parse_user_token("<form></form>"))
        self.assertIsNone(access.parse_user_token(None))

    def test_parse_owner_id(self):
        self.assertEqual(access.parse_owner_id('{"id": 4, "username": "x"}'), 4)
        self.assertEqual(access.parse_owner_id(b'{"id": "7"}'), 7)
        self.assertIsNone(access.parse_owner_id("no json"))
        self.assertIsNone(access.parse_owner_id('{"username": "x"}'))

    def test_is_unauthorized_access_own_resource(self):
        # El recurso propio con 200 es legitimo, no IDOR.
        self.assertFalse(access.is_unauthorized_access(200, '{"id": 1}', own_id=1, req_id=1))

    def test_is_unauthorized_access_foreign_200_is_idor(self):
        # 200 sobre recurso ajeno -> IDOR.
        self.assertTrue(access.is_unauthorized_access(200, '{"id": 2}', own_id=1, req_id=2))

    def test_is_unauthorized_access_denied_is_safe(self):
        # Denegaciones correctas sobre recurso ajeno -> NO es IDOR.
        for status in (401, 403, 404, 500):
            self.assertFalse(access.is_unauthorized_access(status, "", own_id=1, req_id=2))

    def test_is_unauthorized_access_server_reduces_to_own(self):
        # Si el servidor ignora el id y devuelve NUESTRO recurso, no es acceso indebido.
        self.assertFalse(access.is_unauthorized_access(200, '{"id": 1}', own_id=1, req_id=2))

    def test_redact_user_hides_sensitive(self):
        out = access.redact_user(USERS[2])
        self.assertEqual(out["id"], 2)
        self.assertEqual(out["username"], "userB")
        self.assertEqual(out["email"], "[REDACTADO]")
        self.assertEqual(out["password"], "[REDACTADO]")
        self.assertNotIn("userb@lab.local", json.dumps(out))

    def test_looks_like_login(self):
        self.assertTrue(access.looks_like_login("x", "http://h/login.php"))
        self.assertTrue(access.looks_like_login('<input name="Login" value="Login">', ""))
        self.assertFalse(access.looks_like_login("<h1>Welcome</h1>", "http://h/index.php"))

    def test_summarize_probes(self):
        probes = [
            {"id": 1, "status": 200, "accessible": False, "owner": 1},
            {"id": 2, "status": 200, "accessible": True, "owner": 2},
            {"id": 3, "status": 404, "accessible": False, "owner": None},
        ]
        table = access.summarize_probes(probes)
        self.assertIn("propio (legitimo)", table)
        self.assertIn("AJENO ACCESIBLE", table)
        self.assertIn("denegado (ok)", table)


# =============================================================================
# 2) Servidor FALSO vulnerable a IDOR (solo 127.0.0.1)
# =============================================================================
def _login_form_page():
    return (b'<html><form action="login.php" method="post">'
            b'<input type="text" name="username">'
            b'<input type="password" name="password">'
            b'<input type="hidden" name="user_token" value="' + FAKE_TOKEN.encode() + b'" />'
            b'<input type="submit" name="Login" value="Login"></form></html>')


class _FakeIdorHandler(http.server.BaseHTTPRequestHandler):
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

    def _send(self, body, status=200, headers=None, ctype="text/html; charset=utf-8"):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == access.LOGIN_PATH:
            # La pagina de login NO otorga sesion: solo un POST valido lo hace.
            self._send(_login_form_page())
        elif path.startswith(access.RESOURCE_PATH + "/"):
            self._handle_resource(path)
        else:
            self._send(b"<html>not found</html>", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        fields = parse_qs(body, keep_blank_values=True)
        path = urlparse(self.path).path
        if path == access.LOGIN_PATH:
            ok = (fields.get("username") == [EXPECT_USER]
                  and fields.get("password") == [EXPECT_PASS]
                  and fields.get("user_token") == [FAKE_TOKEN])
            if ok:
                self._send(b"<html><h1>Welcome userA</h1></html>",
                           headers={"Set-Cookie": "PHPSESSID=%s; path=/" % FAKE_SESSION})
            else:
                self._send(_login_form_page())
        else:
            self._send(b"<html>not found</html>", status=404)

    def _handle_resource(self, path):
        # Requiere una sesion valida (la del usuario A)...
        if self._cookies().get("PHPSESSID") != FAKE_SESSION:
            self._send(b'{"error": "unauthenticated"}', status=401, ctype="application/json")
            return
        # ...PERO NO verifica la PROPIEDAD del recurso: devuelve 200 con los datos
        # de CUALQUIER id -> vulnerable a IDOR (A01:2021 / CWE-639).
        raw_id = path[len(access.RESOURCE_PATH) + 1:]
        try:
            res_id = int(raw_id)
        except ValueError:
            self._send(b'{"error": "bad id"}', status=404, ctype="application/json")
            return
        user = USERS.get(res_id)
        if user is None:
            self._send(b'{"error": "not found"}', status=404, ctype="application/json")
            return
        self._send(json.dumps(user).encode(), ctype="application/json")


# =============================================================================
# 3) Integracion OFFLINE: ejecuta el modulo REAL contra el servidor falso
# =============================================================================
class TestIntegrationOffline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _FakeIdorHandler)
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

    def test_full_run_idor_vulnerable(self):
        target = "http://127.0.0.1:%d" % self.port
        results = access.run(target, None)

        # Una unica evidencia: el test IDOR.
        self.assertEqual(len(results), 1)
        idor = results[0]
        self.assertEqual(idor["test"], "idor")
        self.assertTrue(idor["vulnerable"])

        # Metadatos OWASP correctos y fichero de evidencia realmente creado.
        self.assertEqual(idor["owasp"], "A01:2021")
        self.assertEqual(idor["cwe"], "CWE-639")
        self.assertEqual(idor["attack"], "T1190")
        self.assertTrue(Path(idor["file"]).is_file())

        # Los identificadores AJENOS (2..5) fueron accesibles; el propio (1) no se
        # marca como acceso indebido.
        for other in ("2", "3", "4", "5"):
            self.assertIn(other, idor["notes"])
        self.assertIn("AJENO ACCESIBLE", idor["notes"])
        self.assertIn("propio (legitimo)", idor["notes"])

        # Redaccion: NINGUN dato sensible de otros usuarios en la evidencia.
        blob = idor["notes"] + idor["response_excerpt"]
        for secret in FOREIGN_SECRETS:
            self.assertNotIn(secret, blob)
        self.assertIn("[REDACTADO]", idor["response_excerpt"])
        # El username ajeno si puede aparecer (prueba de que es OTRO usuario).
        self.assertIn("userB", idor["response_excerpt"])

    def test_lab_unreachable_is_clean(self):
        # Puerto cerrado -> run termina limpio (sin excepcion) y sin evidencia.
        results = access.run("http://127.0.0.1:1", None)
        self.assertEqual(results, [])

    def test_login_failure_is_clean(self):
        # Credenciales incorrectas -> login falla -> sin evidencia, sin excepcion.
        orig = access.LOGIN_PASSWORD
        access.LOGIN_PASSWORD = "wrong-password"
        try:
            results = access.run("http://127.0.0.1:%d" % self.port, None)
        finally:
            access.LOGIN_PASSWORD = orig
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
