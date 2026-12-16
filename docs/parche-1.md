# Parche 1: Inyección SQL (R004)

**Rutas afectadas:** /Registro, /Login, /Imagen y /Descargar (archivo index.py)

## Qué pasaba

La consulta se armaba pegando los datos del usuario directamente en el texto del SQL, así que un atacante podía escribir código SQL en el usuario o la contraseña y cambiar la consulta; con (' OR 1=1 --) entraba con el primer usuario de la base.

## Qué hice

cambié las consultas de las 4 rutas a consultas parametrizadas con %s, pasando los valores aparte en una tupla, así los datos ya nunca se interpretan como SQL.

## El cambio en el código

El commit cambia las 10 consultas de las 4 rutas. Los cambios principales:

**/Registro — insertar usuario:**

```python
# Antes
cursor.execute(f'insert into Usuario values(null,"{request.json["uname"]}","{request.json["email"]}",md5("{request.json["password"]}"))');
# Despues
cursor.execute('insert into Usuario values(null,%s,%s,md5(%s))', (request.json['uname'], request.json['email'], request.json['password']))
```

**/Login — consultar credenciales (y se eliminó el print que mostraba la consulta):**

```python
# Antes
print(f'Select id from  Usuario where uname ="{request.json["uname"]}" and password = md5("{request.json["password"]}")')
cursor.execute(f'Select id from  Usuario where uname ="{request.json["uname"]}" and password = md5("{request.json["password"]}")');
# Despues
cursor.execute('select id from Usuario where uname = %s and password = md5(%s)', (request.json['uname'], request.json['password']))
```

**/Login — guardar el token:**

```python
# Antes
cursor.execute(f'Delete from AccesoToken where id_Usuario = "{R[0][0]}"');
cursor.execute(f'insert into AccesoToken values({R[0][0]},"{T}",now())');
# Despues
cursor.execute('delete from AccesoToken where id_Usuario = %s', (R[0][0],))
cursor.execute('insert into AccesoToken values(%s,%s,now())', (R[0][0], T))
```

**/Imagen — validar token:**

```python
# Antes
cursor.execute(f'select id_Usuario from AccesoToken where token = "{TKN}"');
# Despues
cursor.execute('select id_Usuario from AccesoToken where token = %s', (TKN,))
```

**/Imagen — guardar la imagen (el select max(id) concatenado desaparece usando cursor.lastrowid):**

```python
# Antes
cursor.execute(f'insert into Imagen values(null,"{request.json["name"]}","img/",{id_Usuario})');
cursor.execute('select max(id) as idImagen from Imagen where id_Usuario = '+str(id_Usuario));
R = cursor.fetchall()
idImagen = R[0][0];
cursor.execute('update Imagen set ruta = "img/'+str(idImagen)+'.'+str(request.json['ext'])+'" where id = '+str(idImagen));
# Despues
cursor.execute('insert into Imagen values(null,%s,%s,%s)', (request.json['name'], 'img/', id_Usuario))
idImagen = cursor.lastrowid
cursor.execute('update Imagen set ruta = %s where id = %s', ('img/' + str(idImagen) + '.' + str(request.json['ext']), idImagen))
```

**/Descargar — validar token y buscar la imagen:**

```python
# Antes
cursor.execute('select id_Usuario from AccesoToken where token = "'+TKN+'"');
cursor.execute('Select name,ruta from  Imagen where id = '+str(idImagen));
# Despues
cursor.execute('select id_Usuario from AccesoToken where token = %s limit 1', (TKN,))
cursor.execute('select name, ruta from Imagen where id = %s', (idImagen,))
```

## Prueba y evidencia

Intento de login con `uname: ' OR 1=1 --`  y el servidor responde `{"R": -3}` (antes del parche ese login entregaba el token del primer usuario).

**Categoría OWASP:** A05:2025 - Injection

## Clasificación OWASP Top 10:2025

- **Categoría OWASP correspondiente:** A05:2025 - Injection.
- **Identificador y nombre oficial de la categoría:** [A05:2025 - Injection](https://owasp.org/Top10/2025/A05_2025-Injection/) (OWASP Top 10:2025).
- **Explicación breve de por qué corresponde a este parche:** El parche corrige la construcción de consultas SQL concatenando/interpolando datos controlados por el usuario (`uname`, `password`, `email`, `token`, `id`) en las rutas `/Registro`, `/Login`, `/Imagen` y `/Descargar`. Esa falta de separación entre datos y comando permite alterar la consulta (SQL injection), exactamente el tipo de falla descrita por A05:2025 (que incluye CWE-89 "SQL Injection" y recomienda consultas parametrizadas/APIs seguras).
- **Enlace a la documentación oficial que respalda la clasificación:** https://owasp.org/Top10/2025/A05_2025-Injection/
