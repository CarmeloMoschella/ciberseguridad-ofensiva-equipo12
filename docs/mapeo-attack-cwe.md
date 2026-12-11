# Mapeo OWASP / CWE / MITRE ATT&CK

Relación entre cada prueba de la herramienta y las clasificaciones OWASP Top 10 (2021),
CWE y MITRE ATT&CK. Los valores de `recon` y `scan` son los que cada módulo escribe en su evidencia
(`src/core/evidence.py`). Las filas de `sqli`, `auth`, `access` y `report` corresponden a
módulos en desarrollo y reflejan el mapeo previsto.
## Tabla de mapeo

| Módulo | Prueba (`test`) | OWASP 2021 | CWE | MITRE ATT&CK |
|---|---|---|---|---|
| recon | `recon_endpoints` | N/A (descubrimiento) | N/A | T1595 Active Scanning (T1595.003 Wordlist Scanning) |
| scan | `scan_service` | N/A (identificación) | N/A | T1046 Network Service Discovery |
| sqli | `boolean_or` | A03:2021 Injection | CWE-89 SQL Injection | T1190 Exploit Public-Facing Application |
| sqli | `union_dump` | A03:2021 Injection | CWE-89 SQL Injection | T1190 Exploit Public-Facing Application |
| sqli | `time_based` | A03:2021 Injection | CWE-89 SQL Injection | T1190 Exploit Public-Facing Application |
| auth | `no_lockout` | A07:2021 Identification and Authentication Failures | CWE-307 Improper Restriction of Excessive Authentication Attempts | T1110 Brute Force |
| auth | `cookie_flags` | A07:2021 Identification and Authentication Failures | CWE-1004 Sensitive Cookie Without 'HttpOnly' / CWE-614 Sensitive Cookie Without 'Secure' | T1539 Steal Web Session Cookie |
| auth | `user_enum` | A07:2021 Identification and Authentication Failures | CWE-204 Observable Response Discrepancy | T1087 Account Discovery |
| access | `broken_access_low` | A01:2021 Broken Access Control | CWE-284 Improper Access Control / CWE-285 Improper Authorization | T1190 Exploit Public-Facing Application |
| access | `control_high` | A01:2021 Broken Access Control (control negativo: acceso denegado) | CWE-284 Improper Access Control | T1190 Exploit Public-Facing Application |
| report | — | — | — | — (consolida la evidencia, no ataca) |

## Cobertura por categoría OWASP

| OWASP 2021 | Módulo | Pruebas |
|---|---|---|
| A01:2021 Broken Access Control | `src/exploit/access.py` | 2 (1 vulnerable + 1 control negativo) |
| A03:2021 Injection | `src/exploit/sqli.py` | 3 |
| A07:2021 Identification and Authentication Failures | `src/exploit/auth.py` | 3 |

## Fases del ataque

| Fase | Módulos | Táctica ATT&CK |
|---|---|---|
| Reconocimiento | recon | Reconnaissance (TA0043) |
| Descubrimiento | scan | Discovery (TA0007) |
| Acceso inicial / explotación | sqli, access | Initial Access (TA0001) |
| Acceso a credenciales | auth | Credential Access (TA0006) |
| Informe | report | — |

## Referencias

- OWASP Top 10 (2021): https://owasp.org/Top10/
- CWE: https://cwe.mitre.org/
- MITRE ATT&CK Enterprise: https://attack.mitre.org/
