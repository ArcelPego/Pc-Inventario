INVENTARIO DE COMPUTADORAS WEB v3

Usuario inicial:
  Usuario: admin
  Contraseña: admin123

Novedades v3:
- Bitácora de inicio/cierre de sesión.
- Bitácora de creación, modificación, eliminación y exportación.
- Registro de quién creó y quién modificó cada equipo.
- Nuevos rubros: DNS, grupo, etiqueta y usuario control interno.
- Checklist con palomita para:
  JAVA-RAC, Escritorio remoto, Boot solo SATA, PASS Setup, PassSISDCH,
  Radmin Server, Cuenta Microsoft OFF, Tipo de letra, Extender partición,
  Controladores actualizados, Activación de Windows y Activación de Office.
- El botón principal en la tabla ahora dice VER.
- Dentro de VER aparece el botón EDITAR para administrador y capturador.
- El consultor solo puede ver información y exportar.

Instalación:
1. Abrir CMD o PowerShell dentro de la carpeta.
2. Instalar dependencias:
   py -m pip install -r requirements.txt
3. Ejecutar:
   py app.py
4. Abrir en navegador:
   http://127.0.0.1:5000

Acceso desde otra computadora de la red:
- Entrar a http://IP_DEL_SERVIDOR:5000
- Permitir el puerto 5000 en el Firewall de Windows.

Notas:
- Si ya existe inventario_web.db de v2, la v3 intenta agregar automáticamente las columnas nuevas.
- Para producción se recomienda cambiar app.secret_key y usar Waitress/Nginx o un servidor WSGI.

CAMBIOS V4 APLICADOS
- Tema visual adaptable automáticamente al tema claro/oscuro de Windows/navegador.
- Checklist sustituido por el nuevo listado solicitado.
- Catálogo fijo de áreas en Datos principales.
- Nuevos filtros en Equipos: búsqueda general, área, tipo, RAM por intervalos, disco por intervalos y sistema operativo.
- Exportación de Excel respeta los filtros actuales desde Equipos.
- La base de datos migra automáticamente agregando los nuevos campos de checklist.

NOTA PARA FILTROS DE DISCO
Para mejor precisión en rangos, captura disco en GB: 256, 512, 1024, 2048, etc.
