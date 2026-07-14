CAMBIOS V6 - Inventario de Computadoras

1) Escaneo de red solo administrador
- La ruta /ip_scan ahora requiere rol administrador.
- El menú Escaneo de red solo aparece para administradores.

2) Visto bueno del administrador
- Se agregaron campos automáticos en la tabla equipos:
  visto_bueno, visto_bueno_por, fecha_visto_bueno, observaciones_visto_bueno.
- Si captura un capturador, el equipo queda Pendiente de visto bueno.
- Si modifica un capturador, el equipo vuelve a Pendiente de visto bueno.
- El administrador puede validar desde:
  a) Vista del equipo.
  b) Lista de equipos.
  c) Menú Pendientes visto bueno.
- El reporte Excel incluye estado de visto bueno.

3) Búsqueda por visto bueno
- En Equipos se agregó filtro: Todos / Pendientes / Con visto bueno.

4) Tablas y búsquedas responsivas
- Las tablas ahora permiten desplazamiento horizontal izquierda/derecha.
- Se ajustó CSS para pantallas pequeñas y medianas.

NOTA:
La base de datos se migra automáticamente al iniciar app.py. No necesitas borrar inventario_web.db.
