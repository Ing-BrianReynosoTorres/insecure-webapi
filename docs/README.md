# Catálogo de parches de seguridad

Este catálogo resume los parches de hardening aplicados a `index.py` (API Bottle del repositorio) y clasifica cada vulnerabilidad según el **OWASP Top 10:2025** (versión más reciente publicada del OWASP Top 10 al momento de esta verificación).

## Referencia de clasificación (OWASP)

- Versión utilizada: **OWASP Top 10:2025** (publicada como la versión vigente/"current" del proyecto OWASP Top 10).
- Página oficial del proyecto (indica que la versión vigente es 2025): https://owasp.org/www-project-top-ten/
- Sitio de la release 2025: https://owasp.org/Top10/2025/
- Repositorio oficial (fuente): https://github.com/OWASP/Top10
- Nota de vigencia (verificada el 2026-12-16): no se encontró una versión posterior a la 2025 publicada en la página oficial del proyecto ni en el sitio de la release.

## Catálogo

| Parche | Documento | Vulnerabilidad corregida (resumen) | Ruta(s) afectada(s) | Categoría OWASP Top 10:2025 | Justificación / CWEs relacionados (referencia) |
|---|---|---|---|---|---|
| 1 | [parche-1.md](./parche-1.md) | Concatenación de entrada del usuario en consultas SQL (inyección SQL). | `/Registro`, `/Login`, `/Imagen`, `/Descargar` | **A05:2025 - Injection** | La entrada no confiable se concatena en consultas y altera su estructura. A05:2025 cubre inyección SQL (p. ej. CWE-89) y la falta de consultas parametrizadas. Ref: https://owasp.org/Top10/2025/A05_2025-Injection/ |
| 2 | [parche-2.md](./parche-2.md) | Contraseñas almacenadas con MD5 (rápido, sin sal) y comparación directa en SQL; migración a PBKDF2-HMAC-SHA256 con sal e iteraciones y comparación en tiempo constante. | `/Registro`, `/Login` | **A04:2025 - Cryptographic Failures** | Uso de hash débil/sin sal para contraseñas y esfuerzo computacional insuficiente. A04:2025 incluye CWE-327 (algoritmo criptográfico roto/riesgoso), CWE-328 (hash reversible de un solo sentido), CWE-759 (hash sin sal), CWE-916 (hash de contraseña con esfuerzo insuficiente) y recomienda Argon2/scrypt/PBKDF2 con factor de trabajo. Ref: https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/ |
| 3 | [parche-3.md](./parche-3.md) | BOLA/IDOR: se podía descargar la imagen de otro usuario cambiando el `id` (solo se validaba que el token existiera, no la propiedad del recurso). | `/Descargar` (y validación de token en `/Imagen`) | **A01:2025 - Broken Access Control** | Falta de control de autorización a nivel de objeto (IDOR/BOLA): el usuario autenticado accede a recursos de otros al manipular el identificador. A01:2025 describe explícitamente "Permitting viewing or editing someone else's account by providing its unique identifier (insecure direct object references)" y mapea CWE-639, CWE-862, CWE-863, CWE-284. Ref: https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/ |
| 4 | [parche-4.md](./parche-4.md) | Path traversal y falta de validación de extensión/nombre al guardar imágenes (la extensión del cliente se usaba para construir la ruta). | `/Imagen` | **A01:2025 - Broken Access Control** | El recorrido de ruta permite escapar del directorio previsto y escribir/acceder archivos fuera del límite autorizado. A01:2025 mapea CWE-22 (Path Traversal), CWE-23 (Relative Path Traversal), CWE-36 (Absolute Path Traversal). Ref: https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/ |
| 5 | [parche-5.md](./parche-5.md) | (a) `debug=True` en producción; (b) tokens predecibles (fecha + `random.random()` + SHA1/MD5); (c) escritura de consultas/token en texto claro en `/tmp/log`. | `getToken()`, arranque de la app, `/Login` | **A02:2025 - Security Misconfiguration** (a) + **A04:2025 - Cryptographic Failures** (b) + **A09:2025 - Security Logging & Alerting Failures** (c) | (a) Depuración habilitada y configuración insegura: A02:2025 incluye configuraciones inseguras y mapea CWE-489 (Active Debug Code) / CWE-16 (Configuration). (b) Generación de tokens predecible con aleatoriedad débil/no criptográfica: A04:2025 mapea CWE-330/CWE-331/CWE-338/CWE-340/CWE-1241 (valores aleatorios insuficientes/PRNG predecible). (c) Registro de datos sensibles (token/consultas) en archivo de log: A09:2025 cubre "inserting sensitive data into log files" y mapea CWE-532 (Insertion of Sensitive Information into Log File). Refs: https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/ , https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/ , https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/ |

## Detalle de referencias oficiales consultadas

| Referencia | URL | Uso |
|---|---|---|
| OWASP Top 10 (proyecto oficial, indica versión vigente) | https://owasp.org/www-project-top-ten/ | Confirmar que la versión más reciente publicada es OWASP Top 10:2025. |
| OWASP Top 10:2025 (sitio de la release) | https://owasp.org/Top10/2025/ | Confirmar la release 2025 y el listado de categorías. |
| A01:2025 - Broken Access Control | https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/ | Clasificación de IDOR/BOLA (parche 3) y Path Traversal (parche 4); CWEs mapeados (CWE-639, CWE-22/23/36, etc.). |
| A02:2025 - Security Misconfiguration | https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/ | Clasificación de `debug=True` / configuración insegura (parche 5a); CWE-489/CWE-16. |
| A04:2025 - Cryptographic Failures | https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/ | Clasificación de MD5/sin sal para contraseñas (parche 2) y tokens predecibles/PRNG débil (parche 5b); CWEs y recomendaciones de hashing de contraseñas. |
| A05:2025 - Injection | https://owasp.org/Top10/2025/A05_2025-Injection/ | Clasificación de inyección SQL (parche 1); CWE-89 y uso de consultas parametrizadas. |
| A09:2025 - Security Logging & Alerting Failures | https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/ | Clasificación de exposición de datos sensibles en logs (parche 5c); CWE-532. |
| Repositorio oficial OWASP Top 10 | https://github.com/OWASP/Top10 | Fuente oficial del proyecto/release. |

## Criterio de clasificación

- Se asignó la categoría según la **causa raíz** de la vulnerabilidad descrita en cada parche (no por el nombre del archivo ni por la categoría histórica).
- Cuando un parche corrige hallazgos de causas distintas (parche 5), se listan las categorías correspondientes a cada hallazgo, de forma explícita.
- No se usaron categorías obsoletas: la referencia es OWASP Top 10:2025 (las etiquetas `A0x:2021` se consideran desactualizadas frente a esta release).
