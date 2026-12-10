# Código de ética y uso responsable

Esta herramienta ejecuta **ataques reales**. Su único fin es académico (Ciberseguridad
Ofensiva, UCAB, Equipo 12) y solo puede usarse contra el laboratorio propio descrito
en [`lab/README.md`](../lab/README.md).

## Compromisos del equipo

1. **Solo objetivos autorizados.** La herramienta se usa exclusivamente contra el
   laboratorio DVWA local (`127.0.0.1` / `localhost`). Nunca contra sistemas de terceros,
   de la universidad ni de producción.
2. **Autorización explícita.** Ningún integrante ejecuta pruebas sobre un sistema sin
   autorización escrita de su dueño.
3. **Mínimo impacto.** Las pruebas son acotadas: wordlist pequeña y fija en `recon`,
   número limitado de intentos en `auth`, sin fuerza bruta masiva ni denegación de servicio.
4. **Confidencialidad.** Los datos obtenidos en el laboratorio no se publican ni se
   reutilizan fuera del proyecto.
5. **Trazabilidad.** Toda prueba queda registrada como evidencia con fecha y hora (UTC).

## Salvaguardas implementadas en el código

| Salvaguarda | Dónde | Qué hace |
|---|---|---|
| Lista blanca de objetivos | `src/core/targets.py` | Rechaza cualquier host que no sea `127.0.0.1` o `localhost` (código de salida 2). |
| Banner de descargo | `src/core/banner.py` | Antes de cualquier módulo `exploit`, exige escribir `ACEPTO`; si no, se bloquea (código 2). |
| Guardia de host en el cliente HTTP | `recon`, `scan` | Valida que cada petición vaya al host autorizado; `scan` además rechaza redirecciones a otro host y `recon` no sigue redirecciones. |
| Saneado de evidencia | `src/core/evidence.py` | Reemplaza contraseñas, tokens, cookies y `PHPSESSID` por `[REDACTADO]`. |
| Integridad de evidencia | `src/core/evidence.py` | Guarda el hash SHA-256 de cada respuesta y de cada archivo de evidencia. |
| Laboratorio aislado | `lab/compose.yml` | DVWA publicado solo en `127.0.0.1:4280`; la base de datos en una red interna. |

## Marco legal

El acceso no autorizado a sistemas informáticos es delito. En Venezuela, la
**Ley Especial contra los Delitos Informáticos** (2001) sanciona, entre otros, el
acceso indebido a sistemas (art. 6) y el sabotaje o daño a sistemas (art. 7).
Usar esta herramienta fuera del laboratorio autorizado es responsabilidad exclusiva
de quien la ejecuta.

## Aceptación

Cada integrante declara haber leído este código y se compromete a cumplirlo.

| Integrante | Nombre | Acepto |
|---|---|---|
| Integrante 1 | | ☐ |
| Integrante 2 | Jose Gomez | ☐ |
| Integrante 3 | | ☐ |
| Integrante 4 | | ☐ |
