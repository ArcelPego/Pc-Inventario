CAMBIOS V7 - Inventario de computadoras

1) Scan IP con asociación por MAC
- El escaneo ahora intenta leer la tabla ARP después del ping.
- Compara equipos por MAC además de IP.
- Si detecta una MAC registrada en una IP diferente, muestra el estado:
  "MAC registrada con IP diferente".
- Desde el Scan IP el administrador puede presionar "Actualizar IP" para corregir la IP del equipo registrado.
- Al registrar un equipo nuevo desde el scan, se manda automáticamente IP y MAC al formulario.

2) Extensión telefónica
- Se agregó el campo "Extensión teléfono" en el llenado de datos.
- Se muestra en ver equipo, listado, búsqueda general y exportación a Excel.
- La base de datos migra automáticamente agregando la columna extension_telefono si ya existe una BD anterior.

3) Antivirus / Cuenta Microsoft
- Se quitó el campo "Usuario antivirus" del formulario y del reporte Excel.
- Se conserva Antivirus Endpoint, Estado antivirus y Cuenta Microsoft.

4) Reportes
- Exportación de inventario actualizada a v7.
- Exportación de Scan IP incluye IP detectada, IP registrada, cambio IP y MAC.

Notas:
- Para obtener MAC de equipos activos, el sistema depende de la tabla ARP del equipo servidor. Funciona mejor en el mismo segmento de red.
- En redes con firewall o equipos que no respondan ping, puede no aparecer la MAC.
