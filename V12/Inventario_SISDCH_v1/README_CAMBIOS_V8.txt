CAMBIOS V8 - SCAN IP PROFESIONAL

1) Motor de escaneo mejorado
- Limpia caché ARP antes de escanear.
- Hace ping concurrente para acelerar el escaneo.
- Consulta MAC por tres métodos:
  a) arp -a
  b) PowerShell Get-NetNeighbor
  c) nbtstat -A IP

2) Detección por MAC
- El sistema compara primero por MAC normalizada.
- Si la MAC ya existe con otra IP, marca "MAC registrada con IP diferente".
- Se conserva botón "Actualizar IP" para administrador.

3) Prevención de duplicados
- Al crear o editar equipos, normaliza la MAC a formato AA:BB:CC:DD:EE:FF.
- Si la MAC ya existe, no permite crear duplicado y manda al equipo existente.

4) Más datos en Scan IP
- IP detectada
- IP registrada
- MAC detectada
- MAC registrada
- Hostname
- Fabricante aproximado por OUI
- Estado visual
- Acciones

5) Exportación Excel actualizada
- Incluye MAC detectada, MAC registrada, hostname y fabricante.

NOTA IMPORTANTE
La MAC real solo se puede obtener directamente desde el equipo que escanea cuando el destino está en el mismo segmento/VLAN. Si escaneas otra red pasando por router, verás la MAC del gateway o no verás MAC.
