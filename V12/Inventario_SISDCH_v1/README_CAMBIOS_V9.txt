Inventario TI - v9 Scan tipo Advanced IP Scanner

Cambios principales:
- Motor de escaneo avanzado sin instalar nada en los equipos.
- Detección de equipos por ICMP y por puertos TCP comunes para equipos que bloquean ping.
- Obtención de MAC con varios métodos internos y selección del mejor dato disponible.
- Intento de lectura remota por WMI/CIM cuando la red, el firewall y los permisos lo permiten.
- No se muestra la fuente interna de detección en pantalla ni en Excel.
- Se conserva detección por MAC registrada con IP diferente.
- Se conserva botón de Actualizar IP desde el Scan IP.
- Se conserva registro directo con IP, MAC y hostname detectado.

Nota:
Para obtener MAC real fuera del segmento/VLAN sin instalar agente, la red debe permitir consultas remotas y la cuenta que ejecuta el sistema debe tener permisos suficientes en los equipos destino. Si no hay permisos o el firewall bloquea, la MAC puede quedar vacía.
