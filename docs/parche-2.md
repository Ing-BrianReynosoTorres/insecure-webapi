# Parche 2: Contraseñas con MD5 (R004)

**Rutas afectadas:** /Registro (guarda la contraseña) y /Login (la verifica). Se agregan las funciones hashPassword() y verifyPassword()

## Qué pasaba

las contraseñas se guardaban como md5(contraseña) dentro de la consulta; MD5 es rapidísimo y no usa sal, así que con tablas precalculadas se adivinan en segundos y dos usuarios con la misma contraseña quedan guardados igual.

## Qué hice

ahora se usa PBKDF2-HMAC-SHA256 con una sal aleatoria de 16 bytes y 260000 iteraciones; se guarda como pbkdf2_sha256$260000$sal$hash; la comparación se hace con hmac.compare_digest y los usuarios viejos con MD5 entran una vez y su contraseña se migra sola a PBKDF2]

## El cambio en el código

**Nuevas funciones (y los imports hmac y os):**

```python
PBKDF2_ITERACIONES = 260000

def hashPassword(password):
    sal = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', str(password).encode(), sal, PBKDF2_ITERACIONES)
    return 'pbkdf2_sha256$%d$%s$%s' % (PBKDF2_ITERACIONES, base64.b64encode(sal).decode(), base64.b64encode(dk).decode())

def verifyPassword(password, guardado):
    if not guardado:
        return False
    guardado = str(guardado)
    if guardado.startswith('pbkdf2_sha256$'):
        try:
            _, iteraciones, sal, esperado = guardado.split('$')
            dk = hashlib.pbkdf2_hmac('sha256', str(password).encode(), base64.b64decode(sal), int(iteraciones))
            return hmac.compare_digest(base64.b64encode(dk).decode(), esperado)
        except Exception:
            return False
    return hmac.compare_digest(hashlib.md5(str(password).encode()).hexdigest(), guardado.lower())
```

**/Registro — cómo se guarda la contraseña:**

```python
# Antes (consulta del parche 1, aun con md5)
cursor.execute('insert into Usuario values(null,%s,%s,md5(%s))', (request.json['uname'], request.json['email'], request.json['password']))
# Despues
cursor.execute('insert into Usuario values(null,%s,%s,%s)', (request.json['uname'], request.json['email'], hashPassword(request.json['password'])))
```

**/Login — cómo se verifica (y migración de usuarios viejos con MD5):**

```python
# Antes (el login buscaba directamente el md5 en la consulta)
cursor.execute('select id from Usuario where uname = %s and password = md5(%s)', (request.json['uname'], request.json['password']))
# Despues
cursor.execute('select id, password from Usuario where uname = %s', (request.json['uname'],))
...
idLogin = R[0][0]
passwordGuardado = R[0][1]
if not verifyPassword(request.json['password'], passwordGuardado):
    db.close()
    return {"R":-3}
if not str(passwordGuardado).startswith('pbkdf2_sha256$'):
    try:
        with db.cursor() as cursor:
            cursor.execute('update Usuario set password = %s where id = %s', (hashPassword(request.json['password']), idLogin))
        db.commit()
    except Exception as e:
        print(e)
```

La contraseña guardada ahora se ve así: `pbkdf2_sha256$260000$<sal>$<hash>`

## Prueba y evidencia

Registré un usuario y consulté la base de datos: la contraseña queda guardada empezando con `pbkdf2_sha256$260000$...` (antes eran 32 letras hexadecimales de MD5).

## Clasificación OWASP Top 10:2025

- **Categoría OWASP correspondiente:** A04:2025 - Cryptographic Failures.
- **Identificador y nombre oficial de la categoría:** [A04:2025 - Cryptographic Failures](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/) (OWASP Top 10:2025).
- **Explicación breve de por qué corresponde a este parche:** El parche reemplaza el almacenamiento de contraseñas con MD5 (hash rápido, sin sal, vulnerable a tablas precalculadas/fuerza bruta) por PBKDF2-HMAC-SHA256 con sal aleatoria e iteraciones y comparación en tiempo constante. La vulnerabilidad real es un fallo criptográfico en la protección de credenciales en reposo (algoritmo/hash de contraseña débil y sin sal), que A04:2025 cubre explícitamente (p. ej. CWE-327, CWE-328, CWE-759, CWE-916) y para el cual recomienda funciones de hash de contraseñas adaptativas con factor de trabajo.
- **Enlace a la documentación oficial que respalda la clasificación:** https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/
