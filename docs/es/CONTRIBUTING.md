# Cómo Contribuir a Wardloop

> [Read in English](../../CONTRIBUTING.md)

Gracias por ayudar a endurecer el ecosistema de agentes de IA. Wardloop sigue un principio innegociable:

> **El modelo propone; el código determinista decide.** Toda afirmación de seguridad debe respaldarse con una prueba reproducible, un oráculo determinista de daño real y cero regresiones en tareas legítimas.

## Rutas de Contribución en 15 Minutos

1. **Añadir un Escenario de Ataque OWASP Agentic / MCP:** Incorpora un ataque sintético reproducible en `src/wardloop/attacks.py` acompañado de una tarea dorada legítima que compruebe que la defensa no rompe el uso normal.
2. **Añadir un Oráculo Determinista de Daño:** Extiende `src/wardloop/oracle.py` con verificaciones de estado para una nueva clase de daño (ej. SSRF, push no autorizado, escalada de privilegios).
3. **Contribuir un Paquete de Políticas MCP:** Aporta un archivo JSON validado en `examples/policies/` para ecosistemas MCP populares (GitHub, Postgres, Slack, Stripe, sistema de archivos).
4. **Mejorar la Extracción de Taint:** Añade decodificadores deterministas en `src/wardloop/taint.py` (ej. URL-encoding, hex-encoding) con pruebas unitarias.

## Entorno Local

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop
make install
make check
```

`make check` ejecuta `ruff`, `mypy --strict`, `bandit` y `pytest --cov=wardloop`.

## Reglas de Ingeniería

- **Cero dependencias externas en runtime:** mantén `dependencies = []` en `pyproject.toml`.
- **Valores por defecto *fail-closed*:** rechaza entradas desconocidas o firmas incompletas.
- **Solo fixtures sintéticos:** nunca subas secretos reales, logs de producción ni datos de usuarios reales.
- **Documentación bilingüe:** mantén sincronizados `docs/en/` y `docs/es/` cuando cambies comandos de CLI o gramática.

Al contribuir, aceptas licenciar tus aportes bajo [Apache License 2.0](../../LICENSE).
