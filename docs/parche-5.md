# Parche 5: Debug habilitado, tokens predecibles y token en el log (R004)

**Afecta a:** getToken(), la última línea de index.py y el bloque de /Login que escribía /tmp/log

## Qué pasaba

el servidor corría con debug=True y eso mostraba los errores internos y una consola en el navegador ante cualquier error; el token se generaba mezclando la fecha y random.random() (predecible); y además el login escribía las consultas con el token en texto claro en el archivo /tmp/log

## Qué hice

puse debug=False, el token ahora se genera con secrets.token_urlsafe(32) que da 43 caracteres impredecibles, y eliminé el bloque que escribía en /tmp/log; el import random se cambió por import secrets

## El cambio en el código

**El import:**

```python
# Antes
import random
# Despues
import secrets
```

**getToken() — antes mezclaba fecha y random con SHA1/MD5:**

```python
# Antes
def getToken():
    tiempo = datetime.now().timestamp()
    numero = random.random()
    cadena = str(tiempo) + str(numero)
    numero2 = random.random()
    cadena2 = str(numero)+str(tiempo)+str(numero2)
    m = hashlib.sha1()
    m.update(cadena.encode())
    P = m.hexdigest()
    m = hashlib.md5()
    m.update(cadena.encode())
    Q = m.hexdigest()
    return f"{P[:20]}{Q[20:]}"
# Despues
def getToken():
    return secrets.token_urlsafe(32)
```

**El bloque de /tmp/log que se elimina por completo:**

```python
# Antes (esto desaparece del codigo)
with open("/tmp/log","a") as log:
    log.write(f'Delete from AccesoToken where id_Usuario = "{idLogin}"\n')
    log.write(f'insert into AccesoToken values({idLogin},"{T}",now())\n')
```

**La última línea:**

```python
# Antes
run(host='localhost', port=8080, debug=True)
# Despues
run(host='localhost', port=8080, debug=False)
```

## Prueba y evidencia

Hice un login completo y el token entregado tiene 43 caracteres generados con secrets; el archivo /tmp/log ya no existe y el modo debug está en False en el código.

## Clasificación OWASP Top 10:2025

Este parche corrige tres hallazgos de causa raíz distinta, por lo que se justifican varias categorías OWASP (no se fuerza una sola por similitud de nombre):

- **Categoría OWASP correspondiente (a):** A02:2025 - Security Misconfiguration.
  - **Identificador y nombre oficial de la categoría:** [A02:2025 - Security Misconfiguration](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/) (OWASP Top 10:2025).
  - **Explicación breve:** La aplicación se ejecutaba con `debug=True`, exponiendo detalles internos/consola de depuración ante errores. Es una configuración insegura de ejecución (A02:2025; mapea CWE-489 "Active Debug Code" / CWE-16 "Configuration").

- **Categoría OWASP correspondiente (b):** A04:2025 - Cryptographic Failures.
  - **Identificador y nombre oficial de la categoría:** [A04:2025 - Cryptographic Failures](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/) (OWASP Top 10:2025).
  - **Explicación breve:** El token se generaba con valores predecibles (`datetime` + `random.random()`) y hashes no aptos para este fin (SHA1/MD5), lo que permite predecir/forjar tokens de sesión. Es un fallo criptográfico por uso de aleatoriedad insuficiente/PRNG no criptográfico (A04:2025; mapea CWE-330, CWE-331, CWE-338, CWE-340, CWE-1241).

- **Categoría OWASP correspondiente (c):** A09:2025 - Security Logging & Alerting Failures.
  - **Identificador y nombre oficial de la categoría:** [A09:2025 - Security Logging & Alerting Failures](https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/) (OWASP Top 10:2025).
  - **Explicación breve:** El login escribía en `/tmp/log` consultas y el token en texto claro, exponiendo credenciales de sesión en archivos de log. A09:2025 cubre explícitamente la inserción de datos sensibles en archivos de log (CWE-532 "Insertion of Sensitive Information into Log File").

- **Enlaces a la documentación oficial que respalda la clasificación:**
  - https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/
  - https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/
  - https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/
