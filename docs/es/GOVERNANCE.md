# Gobernanza del Proyecto

> [Read in English](../../GOVERNANCE.md)

Este documento define cómo se gobierna Wardloop, cómo se toman decisiones técnicas y de seguridad, y cómo los contribuidores ascienden a mantenedores.

## Principios

1. **Evidencia por encima de jerarquía:** Las decisiones técnicas se rigen por pruebas reproducibles, modelo de amenazas y benchmarks deterministas.
2. **Seguridad *fail-closed* primero:** Si la comodidad entra en conflicto con una invariante de seguridad, prevalece la seguridad salvo ADR explícito con opt-in documentado.
3. **Participación abierta:** Cualquier persona puede proponer ataques, oráculos, paquetes de políticas o parches bajo Apache-2.0.

## Roles y Permisos

| Rol | Responsabilidades | Permisos |
| --- | --- | --- |
| **Contribuidor** | Reporta bugs, propone escenarios de ataque, documentación y PRs según [CONTRIBUTING.md](CONTRIBUTING.md). | Lectura / PRs desde fork |
| **Revisor de Triaje** | Etiqueta issues, verifica reproducciones mínimas y revisa documentación/benchmarks. | Triaje |
| **Mantenedor** | Revisa e integra PRs estándar, gestiona releases y cuida el roadmap. | Escritura + aprobación de PRs |
| **Mantenedor de Seguridad** | Custodia `SECURITY.md`, `.github/`, `policy.py`, `taint.py`, `countersign.py`, `approval_server.py`, `mcp_proxy.py`, `mcp_http.py` y gestiona avisos privados de vulnerabilidades. | Admin / compuerta `CODEOWNERS` |

La lista vigente vive en [MAINTAINERS.md](../../MAINTAINERS.md).

## Toma de Decisiones

- **Correcciones, tests, docs y escenarios de benchmark:** Consenso ágil — 1 aprobación de Mantenedor + todos los checks de CI y Seguridad en verde.
- **Cambios críticos de seguridad** (gramática cerrada, criptografía de contrafirma, proxy MCP, workflows): Requieren ADR en `docs/adr/`, revisión explícita de Mantenedor de Seguridad vía `CODEOWNERS` y cero regresiones.
- **Cambios incompatibles (*breaking*):** Requieren incremento SemVer, aviso en `CHANGELOG.md` y guía de migración bilingüe.

## Acceso a Mantenedor y Continuidad

Quienes aporten **5+ PRs integrados** con rigor de pruebas, seguridad y revisiones constructivas pueden ser nominados a Mantenedor. Tras 6+ meses de inactividad sin aviso, un mantenedor pasa a estado **Emérito** revocando permisos de escritura bajo principio de mínimo privilegio.
