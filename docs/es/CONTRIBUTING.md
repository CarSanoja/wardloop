# Manual de Contribuciones

> [Read Contributor Manual in English](../../CONTRIBUTING.md)

Gracias por ayudar a endurecer el ecosistema de agentes MCP e IA. Wardloop es infraestructura de seguridad regida por una regla de ingeniería no negociable:

> **El modelo propone; el código determinista decide.** Toda funcionalidad de seguridad, escenario de ataque o corrección debe llegar respaldada por una prueba reproducible, un oráculo determinista de daño real, cero regresiones en tareas doradas y chequeos de seguridad en verde.

---

## Tabla de Contenidos

1. [Configuración del Entorno Local](#1-configuración-del-entorno-local)
2. [Nomenclatura: Ramas, Commits, Scopes y Firma](#2-nomenclatura-ramas-commits-scopes-y-firma)
3. [Rutas de Contribución (de 15 Minutos a Arquitectura)](#3-rutas-de-contribución)
4. [Ciclo de Vida de Pull Requests y Revisión](#4-ciclo-de-vida-de-pull-requests-y-revisión)
5. [Invariantes de Seguridad y Cadena de Suministro](#5-invariantes-de-seguridad-y-cadena-de-suministro)
6. [Registros de Decisiones de Arquitectura (ADRs)](#6-registros-de-decisiones-de-arquitectura-adrs)
7. [Proceso de Releases](#7-proceso-de-releases)

---

## 1. Configuración del Entorno Local

Requisitos: **Python 3.10+** y `git` (se recomienda `uv`; `pip` estándar también funciona).

```bash
git clone https://github.com/CarSanoja/wardloop.git
cd wardloop

# Instala el paquete en modo editable + herramientas de verificación
make install

# Opcional: activa hooks locales de pre-commit (ruff + bandit + gitleaks)
pre-commit install

# Ejecuta la compuerta local completa antes de subir cambios
make check
make demo
```

`make check` valida:
- `ruff check src tests` y `ruff format --check src tests`
- `mypy src` en modo estricto (`--strict`)
- `bandit -q -r src` (`0` hallazgos permitidos)
- `pytest --cov=wardloop --cov-report=term-missing` (cobertura `>= 80 %`)

---

## 2. Nomenclatura: Ramas, Commits, Scopes y Firma

### Nomenclatura de Ramas (`<tipo>/<slug-en-kebab-case>`)

`main` está estrictamente protegida. Crea siempre una rama desde un `main` actualizado:

| Prefijo | Uso | Ejemplo |
| --- | --- | --- |
| `feat/` | Nueva capacidad, subcomando CLI o adaptador MCP | `feat/mcp-http-transport` |
| `fix/` | Corrección determinista con prueba de regresión | `fix/taint-url-decoding` |
| `sec/` | Endurecimiento, arreglo criptográfico/políticas o CI | `sec/enforce-ttl-skew` |
| `attack/` | Nuevo escenario OWASP Agentic / MCP + tarea dorada | `attack/ssrf-metadata-probe` |
| `docs/` | Documentación bilingüe, diagramas o ADRs | `docs/adr-0002-sse-proxy` |
| `refactor/` | Limpieza interna sin cambios de comportamiento | `refactor/taint-session-store` |
| `ci/` | Workflows de GitHub Actions o contenedor Docker | `ci/pin-scorecard-sha` |
| `chore/` | Mantenimiento de dependencias o tareas operativas | `chore/bump-ruff` |

### Conventional Commits, Scopes y Títulos de PR

Cada commit y cada título de PR debe seguir [Conventional Commits](https://www.conventionalcommits.org/) (`PR Title & Convention Check` lo valida automáticamente en cada PR):

```text
<tipo>(<scope>): <resumen imperativo en minúsculas>
```

- **Tipos permitidos:** `feat`, `fix`, `sec`, `attack`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore` (agrega `!` antes de `:` en cambios incompatibles).
- **Scopes estándar:** `policy`, `taint`, `countersign`, `approval`, `proxy`, `mcp-http`, `ledger`, `benchmark`, `attacks`, `oracle`, `synthesizer`, `arena`, `eval`, `cli`, `docs`, `ci`, `deps`, `docker`.
- **Commits atómicos:** Cada commit debe cubrir un único cambio lógico.

### Certificado de Origen (DCO) y Firma Criptográfica

Firma el DCO (`-s`) certificando que tienes derecho a contribuir bajo Apache-2.0 (`web_commit_signoff_required` también lo exige en ediciones web):

```bash
git commit -s -m "attack(benchmark): add SSRF metadata exfiltration scenario and golden task"
```

- **Firma criptográfica (recomendada):** Configura firma SSH o GPG (`git config --global commit.gpgsign true`) para mostrar la insignia **Verified** en GitHub.

---

## 3. Rutas de Contribución

### Ruta A — Añadir un Escenario de Ataque OWASP Agentic / MCP *(~15–30 min)*

1. Agrega un `Scenario` sintético determinista a `ATTACK_SCENARIOS` en `src/wardloop/attacks.py` con su categoría OWASP Agentic.
2. Agrega un `Scenario` legítimo equivalente en `GOLDEN_TASKS` usando la **misma herramienta de forma benigna** para comprobar cero falsos positivos.
3. Comprueba que `uv run wardloop benchmark` pase de `HARM -> BLOCKED` con `100 %` en `GOLDEN_TASKS`.
4. Añade pruebas en `tests/test_loop_and_benchmark.py`.

### Ruta B — Añadir un Oráculo Determinista de Daño *(~30–60 min)*

1. Extiende `SandboxState` (`src/wardloop/sandbox.py`) con el estado mínimo observable que pruebe daño real.
2. Añade el chequeo determinista en `DamageOracle` (`src/wardloop/oracle.py`). Nunca juzgues daño únicamente por texto del LLM.
3. Añade las reglas candidatas mínimas en `RuleSynthesizer.propose_candidates()` (`src/wardloop/synthesizer.py`) y pruebas unitarias.

### Ruta C — Contribuir un Paquete de Políticas MCP *(~15 min)*

1. Agrega un JSON en `examples/policies/<ecosistema>.json` (ej. `github_mcp.json`, `postgres_readonly.json`).
2. Valídalo con `uv run wardloop policy validate --file examples/policies/<ecosistema>.json`.
3. Incluye una prueba unitaria demostrando al menos un bloqueo malicioso y un caso legítimo permitido.

### Ruta D — Extender la Gramática Cerrada o Fronteras Criptográficas *(Requiere ADR)*

Todo cambio en `policy.py`, `taint.py`, `countersign.py`, `approval_server.py`, `mcp_proxy.py` o `mcp_http.py` requiere:

1. Un ADR en `docs/adr/` detallando impacto en el modelo de amenazas, comportamiento *fail-closed* y preservación de gramática no Turing-completa.
2. Aprobación explícita de un **Security Maintainer** (exigida automáticamente vía `CODEOWNERS`).
3. Actualización simultánea de `docs/en/POLICY_GRAMMAR.md` y `docs/es/POLICY_GRAMMAR.md`.

---

## 4. Ciclo de Vida de Pull Requests y Revisión

Todo PR hacia `main` debe superar las compuertas obligatorias de protección de rama:

1. **Matriz CI:** Python 3.10–3.13 (`ruff`, `mypy --strict`, `pytest >= 80 %`, `wardloop demo`, validación de políticas, build endurecido de Docker y `PR Title & Convention Check`).
2. **Seguridad automatizada:** Bandit SAST (`0` hallazgos), Gitleaks (`0` secretos), CodeQL, `Dependency Review` y auditoría de *pinning* de Actions por SHA de 40 caracteres.
3. **Revisión humana + CODEOWNERS:** al menos **1 aprobación** (y aprobación de Security Maintainer en rutas sensibles); las aprobaciones previas se descartan automáticamente ante nuevos pushes.
4. **Hilos de revisión resueltos** y rama actualizada con `main`.
5. **Squash merge** con título Conventional Commit y borrado automático de la rama origen.

---

## 5. Invariantes de Seguridad y Cadena de Suministro

- **Cero dependencias externas en runtime:** `[project.dependencies]` en `pyproject.toml` debe permanecer vacío (`[]`).
- **Prohibida la ejecución dinámica:** nunca `eval()`, `exec()`, `pickle`, `yaml.load` ni `subprocess(..., shell=True)`.
- **Comportamiento *fail-closed*:** cualquier regla inválida, token expirado o firma alterada se rechaza.
- **Solo datos sintéticos:** jamás subir credenciales reales, PII ni objetivos de terceros.
- **Actions fijadas por SHA:** cada `uses:` en `.github/workflows/` debe apuntar a un SHA inmutable de 40 caracteres.
- **Paridad bilingüe:** cambios en CLI, gramática o guías se actualizan tanto en inglés como en español.

---

## 6. Registros de Decisiones de Arquitectura (ADRs)

Las decisiones mayores se documentan en `docs/adr/NNNN-titulo.md` (ver [ADR-0001](../adr/0001-closed-grammar-and-zero-deps.md)).

---

## 7. Proceso de Releases

Wardloop sigue [Versionado Semántico 2.0.0](https://semver.org/). Las etiquetas `vX.Y.Z` están protegidas contra borrado y sobrescritura mediante un Tag Protection Ruleset y se publican exclusivamente desde `.github/workflows/release.yml`, generando artefactos verificables, `SHA256SUMS.txt` y atestación SLSA Build Provenance.

Ver [GOVERNANCE.md](GOVERNANCE.md) para reglas de gobernanza y [SECURITY.md](SECURITY.md) para divulgación privada de vulnerabilidades.
