# Parche 4: Path Traversal y validación de extensiones en /Imagen (R004)

**Ruta afectada:** /Imagen (archivo index.py)

## Qué pasaba

la extensión llegaba del cliente y se usaba tal cual para armar la ruta del archivo (img/id.ext); con ext = ../../algo se podía escribir fuera de la carpeta img/ y sobrescribir archivos del servidor; el nombre del archivo tampoco se revisaba

## Qué hice

agregué una lista blanca de extensiones permitidas (png, jpg, jpeg, gif, webp, bmp, txt, pdf), sane el nombre (solo letras, números y . _ -, máximo 120 caracteres) y la ruta final se arma con el id numérico de la base y la extensión ya validada

## El cambio en el código

**Lo que se agrega (lista blanca y nombre saneado):**

```python
EXTENSIONES = ('png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'txt', 'pdf')
ext = request.json['ext']
ext = str(ext).strip().lower().lstrip('.')
if ext not in EXTENSIONES:
    db.close()
    return {"R":-5}
nombre = ''.join(c for c in str(request.json['name']) if c.isalnum() or c in '._ -')[:120]
if not nombre.strip() or nombre.strip('. ') == '':
    nombre = 'archivo'
```

**Las líneas que cambian (ya no se usa el texto crudo del cliente):**

```python
# Antes
cursor.execute('insert into Imagen values(null,%s,%s,%s)', (request.json['name'], 'img/', id_Usuario))
cursor.execute('update Imagen set ruta = %s where id = %s', ('img/' + str(idImagen) + '.' + str(request.json['ext']), idImagen))
shutil.move('tmp/'+str(id_Usuario),'img/'+str(idImagen)+'.'+str(request.json['ext']))
# Despues (nombre saneado y extension validada)
cursor.execute('insert into Imagen values(null,%s,%s,%s)', (nombre, 'img/', id_Usuario))
cursor.execute('update Imagen set ruta = %s where id = %s', ('img/' + str(idImagen) + '.' + ext, idImagen))
shutil.move('tmp/'+str(id_Usuario),'img/'+str(idImagen)+'.'+ext)
```

## Prueba y evidencia

Intenté subir un archivo con `ext: ../../evil` para salirme de la carpeta img/ y el servidor respondió `{"R": -5}` (extensión no permitida).

## Clasificación OWASP Top 10:2025

- **Categoría OWASP correspondiente:** A01:2025 - Broken Access Control.
- **Identificador y nombre oficial de la categoría:** [A01:2025 - Broken Access Control](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) (OWASP Top 10:2025).
- **Explicación breve de por qué corresponde a este parche:** En `/Imagen` la extensión proporcionada por el cliente se usaba para construir la ruta del archivo, lo que permitía path traversal (p. ej. `../../...`) y escribir fuera del directorio previsto. El parche restringe la extensión con lista blanca y construye la ruta con un identificador controlado por el servidor; la vulnerabilidad de recorrido de ruta está mapeada explícitamente en A01:2025 (CWE-22, CWE-23, CWE-36).
- **Enlace a la documentación oficial que respalda la clasificación:** https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
