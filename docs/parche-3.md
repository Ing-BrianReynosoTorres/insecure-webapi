# Parche 3: BOLA / IDOR en /Descargar (R004)

**Ruta afectada:** /Descargar (y una comprobación de token en /Imagen)

## Qué pasaba

para descargar una imagen solo se revisaba que el token existiera, pero no de quién era la imagen; cualquier usuario con token podía cambiar el id y bajarse las imágenes de otros usuarios; además, si el token no existía, el fetchall() vacío provocaba un error 500.

## Qué hice

la consulta ahora también trae el id_Usuario de la imagen y se compara con el dueño del token; si no coinciden se responde {"R":-4}; también el id se convierte a número con int() para rechazar lo que no sea numérico y se agregaron las comprobaciones de token inexistente.

## El cambio en el código

**/Descargar — buscar la imagen (ahora también trae el dueño):**

```python
# Antes
cursor.execute('select name, ruta from Imagen where id = %s', (idImagen,))
R = cursor.fetchall()
print(Path("img").resolve(),R[0][1])
return static_file(R[0][1],Path(".").resolve())
# Despues
cursor.execute('select name, ruta, id_Usuario from Imagen where id = %s', (idImagen,))
R = cursor.fetchall()
if not R:
    db.close()
    return {"R":-3}
if str(R[0][2]) != str(id_UsuarioToken):
    db.close()
    return {"R":-4}
return static_file(R[0][1],Path(".").resolve())
```

**/Descargar — el id ahora se valida como número:**

```python
# Antes
idImagen = request.json['id'];
# Despues
try:
    idImagen = int(request.json['id'])
except (TypeError, ValueError):
    db.close()
    return {"R":-1}
```

**/Descargar — comprobación de que el token existe (antes el token vacío rompía la respuesta):**

```python
R = cursor.fetchall()
if not R:
    db.close()
    return {"R":-2}
id_UsuarioToken = R[0][0]
```

**/Imagen — comprobación de token inexistente (antes seguía con un token inválido):**

```python
if not R:
    db.close()
    return {"R":-4}
id_Usuario = R[0][0]
```

## Prueba y evidencia

Registré dos usuarios (A y B); A subió una imagen y B intentó descargarla cambiando el id: el servidor le respondió `{"R": -4}` y no le entregó el archivo, mientras que A sí pudo descargarla normalmente.

## Clasificación OWASP Top 10:2025

- **Categoría OWASP correspondiente:** A01:2025 - Broken Access Control.
- **Identificador y nombre oficial de la categoría:** [A01:2025 - Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) (OWASP Top 10:2025).
- **Explicación breve de por qué corresponde a este parche:** El endpoint `/Descargar` validaba que el token existiera, pero no verificaba que la imagen solicitada perteneciera al usuario autenticado; al cambiar el `id` era posible acceder a recursos de otros usuarios (BOLA/IDOR). Esto es una falla de control de acceso a nivel de objeto, descrita directamente por A01:2025 ("Permitting viewing or editing someone else's account by providing its unique identifier (insecure direct object references)") y mapeada a CWEs como CWE-639/CWE-862/CWE-863.
- **Enlace a la documentación oficial que respalda la clasificación:** https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
