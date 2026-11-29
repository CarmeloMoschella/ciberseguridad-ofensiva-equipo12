import sys

from src.core import art

BANNER = """
==============================================================
 HERRAMIENTA DE AUDITORIA OFENSIVA - USO ACADEMICO
 Ciberseguridad Ofensiva - UCAB - Equipo 12
==============================================================
 Esta herramienta ejecuta pruebas de ataque reales.
 - Solo puede usarse contra el laboratorio local autorizado
   (127.0.0.1 / localhost).
 - Usarla contra sistemas sin autorizacion escrita es ilegal.
 - El uso es responsabilidad exclusiva de quien la ejecuta.
 - Toda accion queda registrada como evidencia.
==============================================================
"""

ACCEPT_WORD = "ACEPTO"


class AcceptanceDenied(Exception):
    pass


def show_greeting(stream_out=None, rng=None):
    stream_out = stream_out or sys.stdout
    stream_out.write(art.greeting(rng) + "\n")
    stream_out.flush()


def require_acceptance(stream_in=None, stream_out=None):
    stream_in = stream_in or sys.stdin
    stream_out = stream_out or sys.stdout
    show_greeting(stream_out)
    stream_out.write(BANNER)
    stream_out.write("Escriba " + ACCEPT_WORD + " para continuar: ")
    stream_out.flush()
    answer = stream_in.readline().strip()
    if answer != ACCEPT_WORD:
        raise AcceptanceDenied("descargo no aceptado")
    return True
