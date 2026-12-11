---
titulo: Componente ético y legal — Salvaguardas
tipo: nodo
---

# Componente ético y legal — Salvaguardas

Salvaguardas obligatorias por diseño, ya implementadas en el núcleo.

1. **Hardcoding de objetivos:** la ejecución solo se permite contra 127.0.0.1/localhost (lista fija en src/core/targets.py, validada antes de cualquier módulo). Un objetivo no autorizado detiene la ejecución (código 2).
2. **Banner de advertencia ética** (src/core/banner.py): descargo de uso académico/autorizado que exige escribir "ACEPTO" antes de lanzar los módulos de explotación.
3. **Marco legal:** referencia a la legislación de delitos informáticos; pruebas solo sobre entornos propios o autorizados.
4. **Compromiso White Hat** firmado por los integrantes.

**Límites:** sin DoS, sin fuerza bruta masiva, sin librerías de terceros para la lógica de ataque, sin persistencia ni puertas traseras.

## Relacionado
- [[arquitectura]] — el núcleo que aplica estas salvaguardas.
- [[estado-repo]] — estado de implementación de las salvaguardas.
- [[vuln-a03-sqli]] — módulo sujeto al banner y a la validación de objetivo.
