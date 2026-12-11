---
titulo: Mapeo metodológico — MITRE ATT&CK (Enterprise)
tipo: nodo
---

# Mapeo metodológico — MITRE ATT&CK (Enterprise)

Trazabilidad de cada fase del laboratorio hacia una táctica y técnica de MITRE ATT&CK.

| Fase | Táctica | Técnica (ID) | Justificación |
|---|---|---|---|
| Reconocimiento | Reconnaissance (TA0043) | T1595 Active Scanning | sondeo activo de la app objetivo del laboratorio. |
| Reconocimiento | Reconnaissance (TA0043) | T1595.003 Wordlist Scanning | enumeración de endpoints con lista controlada. |
| Escaneo/Descubrimiento | Discovery (TA0007) | T1046 Network Service Discovery | identificación del servicio web y versiones en la subred de laboratorio. |
| Explotación controlada | Initial Access (TA0001) | T1190 Exploit Public-Facing Application | explotación de SQLi e IDOR sobre la app del laboratorio. |
| Explotación controlada | Credential Access (TA0006) | T1110 Brute Force | prueba de credenciales de baja intensidad contra login sin bloqueo (A07). |
| Evidencia/Reporte | Collection (TA0009) | T1213 Data from Information Repositories | recolección estructurada de evidencias para el informe. |

## Relacionado
- [[vuln-a03-sqli]] — vulnerabilidad de inyección SQL explotada en la fase de acceso inicial.
- [[vuln-a07-auth]] — fallos de autenticación que habilitan la prueba de credenciales.
- [[vuln-a01-idor]] — control de acceso roto explotado como vector de acceso inicial.
- [[referencias]] — fuentes oficiales de tácticas y técnicas.
