# Banner de bienvenida y descargo ético

Al abrir la herramienta se muestra un **banner ASCII de bienvenida** elegido al azar
entre **5 diseños originales** del Equipo 12 (escudo, candado, terminal, letras y ave),
definidos en `src/core/art.py`.

Antes de cualquier módulo de explotación se muestra además el **descargo ético**
(`src/core/banner.py`), que exige escribir **ACEPTO** para continuar; si no se acepta,
la ejecución se detiene.

## Cómo probar

```bash
env -C <raíz_repo> python3 -m unittest tests.test_art -v
```
