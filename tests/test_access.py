"""Pruebas del modulo A01:2021 Broken Access Control (authbypass de DVWA).

Offline: levanta un servidor FALSO con la biblioteca estandar que emula el
comportamiento de DVWA:
  - login de un usuario no administrador (gordonb),
  - /security.php para fijar el nivel (low/high),
  - /vulnerabilities/authbypass/get_user_data.php que, en low, devuelve TODOS
    los usuarios (broken access control) y, en high, 'Access denied' para un no
    administrador.
No requiere Docker ni red externa. Solo stdlib.
"""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from src.exploit import access

ALL_USERS = [
    {"user_id": "1", "first_name": "admin", "surname": "admin"},
    {"user_id": "2", "first_name": "Gordon", "surname": "Brown"},
    {"user_id": "3", "first_name": "Hack", "surname": "Me"},
    {"user_id": "4", "first_name": "Pablo", "surname": "Picasso"},
    {"user_id": "5", "first_name": "Bob", "surname": "Smith"},
]


# =============================================================================
# Funciones puras
# =============================================================================
class TestPureFunctions(unittest.TestCase):
    def test_parse_users_ok(self):
        body = json.dumps(ALL_USERS)
        users = access.parse_users(body)
        self.assertEqual(len(users), 5)
        self.assertEqual(access.user_id_of(users[0]), 1)

    def test_parse_users_rejects_non_list(self):
        self.assertIsNone(access.parse_users('{"result":"fail"}'))
        self.assertIsNone(access.parse_users("no json"))
        self.assertIsNone(access.parse_users(""))

    def test_is_access_denied(self):
        self.assertTrue(access.is_access_denied('{"result":"fail","error":"Access denied"}'))
        self.assertFalse(access.is_access_denied(json.dumps(ALL_USERS)))

    def test_foreign_users_excludes_own(self):
        foreign = access.foreign_users(ALL_USERS, access.OWN_ID)
        ids = sorted(access.user_id_of(u) for u in foreign)
        self.assertEqual(ids, [1, 3, 4, 5])

    def test_is_broken_access_true_when_foreign_exposed(self):
        self.assertTrue(access.is_broken_access(200, json.dumps(ALL_USERS), access.OWN_ID))

    def test_is_broken_access_false_when_denied(self):
        denied = '{"result":"fail","error":"Access denied"}'
        self.assertFalse(access.is_broken_access(200, denied, access.OWN_ID))

    def test_is_broken_access_false_when_only_own(self):
        own_only = json.dumps([{"user_id": "2", "first_name": "Gordon", "surname": "Brown"}])
        self.assertFalse(access.is_broken_access(200, own_only, access.OWN_ID))

    def test_redact_user_redacts_surname_keeps_identity(self):
        red = access.redact_user(ALL_USERS[0])
        self.assertEqual(red["user_id"], "1")
        self.assertEqual(red["first_name"], "admin")
        self.assertEqual(red["surname"], "[REDACTADO]")

    def test_summarize_users_marks_own_and_foreign(self):
        table = access.summarize_users(ALL_USERS, access.OWN_ID)
        self.assertIn("propio (legitimo)", table)
        self.assertIn("AJENO ACCESIBLE", table)
        self.assertNotIn("Brown", table)  # apellido redactado


# =============================================================================
# Servidor FALSO para la prueba de integracion
# =============================================================================
class _FakeDVWA(BaseHTTPRequestHandler):
    security = {"level": "low"}  # estado compartido entre peticiones

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html"):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path.startswith("/login.php"):
            self._send(200, '<form><input type="hidden" name="user_token" value="tok123"></form>')
        elif self.path.startswith("/security.php"):
            self._send(200, '<form><input type="hidden" name="user_token" value="tok123"></form>')
        elif self.path.startswith("/vulnerabilities/authbypass/get_user_data.php"):
            if self.security["level"] == "high":
                self._send(200, json.dumps({"result": "fail", "error": "Access denied"}), "application/json")
            else:
                self._send(200, json.dumps(ALL_USERS), "application/json")
        else:
            self._send(404, "not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8")
        if self.path.startswith("/login.php"):
            # Login correcto para gordonb/abc123: responde con pagina distinta a login.
            if "username=gordonb" in raw and "password=abc123" in raw:
                self._send(200, "<p>Welcome to DVWA</p>")
            else:
                self._send(200, '<form name="Login"><input name="user_token" value="tok123"></form>')
        elif self.path.startswith("/security.php"):
            if "security=high" in raw:
                self.security["level"] = "high"
            elif "security=low" in raw:
                self.security["level"] = "low"
            self._send(200, "<p>Security level set</p>")
        else:
            self._send(404, "not found")


class TestIntegrationOffline(unittest.TestCase):
    def setUp(self):
        _FakeDVWA.security["level"] = "low"
        self.server = HTTPServer(("127.0.0.1", 0), _FakeDVWA)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def test_full_run_broken_access(self):
        target = "http://127.0.0.1:%d" % self.port
        results = access.run(target, None)
        # Dos evidencias: caso vulnerable (low) y control negativo (high).
        self.assertEqual(len(results), 2)
        low = next(r for r in results if r["test"] == "broken_access_low")
        high = next(r for r in results if r["test"] == "control_high")
        self.assertTrue(low["vulnerable"])
        self.assertFalse(high["vulnerable"])
        self.assertEqual(low["owasp"], "A01:2021")
        self.assertEqual(low["cwe"], "CWE-284")
        self.assertEqual(low["attack"], "T1190")
        # La evidencia no filtra apellidos de terceros.
        self.assertNotIn("Picasso", low["response_excerpt"])
        self.assertNotIn("Brown", low["response_excerpt"])

    def test_login_failure_returns_clean(self):
        # Fuerza un fallo de login usando credenciales que el fake rechaza.
        orig_user = access.LOGIN_USER
        access.LOGIN_USER = "noexiste"
        try:
            results = access.run("http://127.0.0.1:%d" % self.port, None)
        finally:
            access.LOGIN_USER = orig_user
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
