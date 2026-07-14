from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
from datetime import datetime
from io import BytesIO
import ipaddress
import platform
import subprocess
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
import openpyxl

from database import init_db, get_conn

app = Flask(__name__)
app.secret_key = "CAMBIA_ESTA_CLAVE_SECRETA_EN_PRODUCCION"
init_db()

ROLES = ["administrador", "capturador", "consultor"]
AREAS_POI = [
    "DEPARTAMENTO DE PRESTACIONES Y SERVICIOS AL PERSONAL",
    "DEPARTAMENTO DE RELACIONES LABORALES",
    "DEPARTAMENTO DE SERVICIOS ADMINISTRATIVOS",
    "DIRECCION DE CAPITAL HUMANO",
    "DIVISION DE SISTEMAS DE INFORMACION",
    "DIVISION DE ADMISION Y DESARROLLO DEL PERSONAL",
    "DIVISION DE REMUNERACIONES",
    "DIVISION DE TRAYECTORIAS DEL PERSONAL",
]

TIPOS_EQUIPO = ["Escritorio", "Laptop", "All in One", "Mini PC", "Workstation"]
SISTEMAS_OPERATIVOS = ["Windows 10", "Windows 11", "Windows Server", "Linux", "Otro"]
RAM_INTERVALOS = [
    ("", "Todas"),
    ("0-4", "0 a 4 GB"),
    ("5-8", "5 a 8 GB"),
    ("9-16", "9 a 16 GB"),
    ("17-32", "17 a 32 GB"),
    ("33-9999", "Más de 32 GB"),
]
DISCO_INTERVALOS = [
    ("", "Todos"),
    ("0-256", "0 a 256 GB"),
    ("257-512", "257 a 512 GB"),
    ("513-1024", "513 GB a 1 TB"),
    ("1025-2048", "1 TB a 2 TB"),
    ("2049-999999", "Más de 2 TB"),
]

CHECK_FIELDS = [
    ("chk_windows", "Windows"),
    ("chk_defender", "Defender"),
    ("chk_primeras_actualizaciones", "Primeras actualizaciones"),
    ("chk_memoria_virtual", "Memoria virtual"),
    ("chk_ext_particion", "Ext partición"),
    ("chk_pwd_no_caduca", "PWD no caduca"),
    ("chk_tipo_letra", "Tipo de letra"),
    ("chk_office", "Office"),
    ("chk_visio", "Visio"),
    ("chk_project", "Project"),
    ("chk_primer_punto_restauracion", "Primer punto de restauración"),
    ("chk_grupo_trabajo", "Grupo de trabajo"),
    ("chk_activacion_windows", "Activación Windows"),
    ("chk_activacion_office", "Activación Office"),
    ("chk_acrobat_reader", "Acrobat Reader"),
    ("chk_segundas_actualizaciones", "Segundas actualizaciones"),
    ("chk_java_rac", "JAVA-RAC"),
    ("chk_creacion_usuario", "Creación de usuario"),
    ("chk_usuario_rac_escritorio", "Usuario R.A.C y escritorio"),
    ("chk_pruebas_usuario", "Pruebas de usuario"),
    ("chk_etiqueta_check", "Etiqueta"),
    ("chk_tag_ns", "TAG ó N/S"),
    ("chk_pass_setup", "Pass Setup"),
    ("chk_escritorio_remoto", "Escritorio Remoto"),
    ("chk_pass_sisdch", "PassSISDCH"),
    ("chk_boot_solo_data", "Boot solo DATA"),
    ("chk_opera_chrome_firefox", "Opera / Chrome / Firefox"),
    ("chk_endpoint", "Endpoint"),
    ("chk_cuenta_microsoft_off", "Cuenta Microsoft OFF"),
    ("chk_radmin_server", "Radmin Server"),
]


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def registrar_bitacora(accion, tabla=None, registro_id=None, detalle=""):
    try:
        conn = get_conn()
        conn.execute(
            """
            INSERT INTO bitacora (fecha, usuario_id, usuario, rol, accion, tabla, registro_id, detalle, ip_origen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now(), session.get("user_id"), session.get("usuario"), session.get("rol"), accion, tabla, registro_id, detalle, request.remote_addr),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def roles_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("rol") not in roles:
                flash("No tienes permisos para realizar esta acción.", "danger")
                registrar_bitacora("ACCESO_DENEGADO", detalle=f"Intento de acceso a {request.path}")
                return redirect(url_for("dashboard"))
            return f(*args, **kwargs)
        return wrapper
    return decorator


def puede_editar_equipos():
    return session.get("rol") in ["administrador", "capturador"]


@app.context_processor
def inject_helpers():
    return dict(puede_editar_equipos=puede_editar_equipos, roles=ROLES, check_fields=CHECK_FIELDS, areas_poi=AREAS_POI, tipos_equipo=TIPOS_EQUIPO, sistemas_operativos=SISTEMAS_OPERATIVOS, ram_intervalos=RAM_INTERVALOS, disco_intervalos=DISCO_INTERVALOS)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        password = request.form.get("password", "")
        conn = get_conn()
        user = conn.execute("SELECT * FROM usuarios WHERE usuario=? AND activo=1", (usuario,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["nombre"] = user["nombre"]
            session["usuario"] = user["usuario"]
            session["rol"] = user["rol"]
            registrar_bitacora("LOGIN", "usuarios", user["id"], "Inicio de sesión correcto")
            return redirect(url_for("dashboard"))
        registrar_bitacora("LOGIN_FALLIDO", "usuarios", None, f"Usuario capturado: {usuario}")
        flash("Usuario o contraseña incorrectos.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    registrar_bitacora("LOGOUT", "usuarios", session.get("user_id"), "Cierre de sesión")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    conn = get_conn()
    total = conn.execute("SELECT COUNT(*) t FROM equipos").fetchone()["t"]
    errores = conn.execute("SELECT COUNT(*) t FROM equipos WHERE tiene_errores='Sí'").fetchone()["t"]
    actualizados = conn.execute("SELECT COUNT(*) t FROM equipos WHERE actualizado='Sí'").fetchone()["t"]
    usuarios = conn.execute("SELECT COUNT(*) t FROM usuarios WHERE activo=1").fetchone()["t"]
    pendientes_vb = conn.execute("SELECT COUNT(*) t FROM equipos WHERE IFNULL(visto_bueno,0)=0").fetchone()["t"]
    recientes = conn.execute("SELECT * FROM equipos ORDER BY id DESC LIMIT 8").fetchall()
    bitacora = conn.execute("SELECT * FROM bitacora ORDER BY id DESC LIMIT 8").fetchall()
    conn.close()
    return render_template("dashboard.html", total=total, errores=errores, actualizados=actualizados, usuarios=usuarios, pendientes_vb=pendientes_vb, recientes=recientes, bitacora=bitacora)



def filtros_equipos_desde_request():
    return {
        "q": request.args.get("q", "").strip(),
        "area": request.args.get("area", "").strip(),
        "tipo": request.args.get("tipo", "").strip(),
        "ram_intervalo": request.args.get("ram_intervalo", "").strip(),
        "disco_intervalo": request.args.get("disco_intervalo", "").strip(),
        "sistema_operativo": request.args.get("sistema_operativo", "").strip(),
        "visto_bueno": request.args.get("visto_bueno", "").strip(),
    }


def aplicar_filtros_equipos(conn, filtros):
    where = []
    params = []
    q = filtros.get("q")
    if q:
        like = f"%{q}%"
        where.append("""
            (mac LIKE ? OR ip LIKE ? OR dns LIKE ? OR grupo LIKE ? OR etiqueta LIKE ?
             OR usuario_control_interno LIKE ? OR extension_telefono LIKE ? OR usuario_asignado LIKE ? OR nombre_equipo LIKE ?
             OR area LIKE ? OR tipo_computadora LIKE ? OR ram LIKE ? OR disco LIKE ?
             OR sistema_operativo LIKE ? OR numero_serie LIKE ?)
        """)
        params.extend([like] * 15)
    if filtros.get("area"):
        where.append("area = ?")
        params.append(filtros["area"])
    if filtros.get("tipo"):
        where.append("tipo_computadora = ?")
        params.append(filtros["tipo"])
    if filtros.get("sistema_operativo"):
        where.append("sistema_operativo LIKE ?")
        params.append(f"%{filtros['sistema_operativo']}%")
    if filtros.get("visto_bueno") == "pendiente":
        where.append("IFNULL(visto_bueno,0)=0")
    elif filtros.get("visto_bueno") == "aprobado":
        where.append("IFNULL(visto_bueno,0)=1")
    if filtros.get("ram_intervalo"):
        min_gb, max_gb = filtros["ram_intervalo"].split("-", 1)
        where.append("CAST(REPLACE(REPLACE(UPPER(ram), 'GB', ''), 'G', '') AS REAL) BETWEEN ? AND ?")
        params.extend([float(min_gb), float(max_gb)])
    if filtros.get("disco_intervalo"):
        min_gb, max_gb = filtros["disco_intervalo"].split("-", 1)
        # Se capturan los discos en GB. Para TB se recomienda escribir 1024, 2048, etc.
        where.append("CAST(REPLACE(REPLACE(REPLACE(UPPER(disco), 'GB', ''), 'G', ''), 'TB', '000') AS REAL) BETWEEN ? AND ?")
        params.extend([float(min_gb), float(max_gb)])
    sql = "SELECT * FROM equipos"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC"
    return conn.execute(sql, params).fetchall()

@app.route("/equipos")
@login_required
def equipos():
    filtros = filtros_equipos_desde_request()
    conn = get_conn()
    rows = aplicar_filtros_equipos(conn, filtros)
    conn.close()
    return render_template("equipos.html", equipos=rows, filtros=filtros, q=filtros.get("q", ""))


@app.route("/equipos/<int:equipo_id>/ver")
@login_required
def equipo_ver(equipo_id):
    conn = get_conn()
    equipo = conn.execute("SELECT * FROM equipos WHERE id=?", (equipo_id,)).fetchone()
    cambios = conn.execute("SELECT * FROM bitacora WHERE tabla='equipos' AND registro_id=? ORDER BY id DESC LIMIT 20", (equipo_id,)).fetchall()
    conn.close()
    if not equipo:
        flash("Equipo no encontrado.", "danger")
        return redirect(url_for("equipos"))
    return render_template("equipo_ver.html", equipo=equipo, cambios=cambios)


@app.route("/equipos/nuevo", methods=["GET", "POST"])
@roles_required("administrador", "capturador")
def equipo_nuevo():
    if request.method == "POST":
        data = form_equipo()
        data["creado_por"] = session.get("usuario")
        data["fecha_registro"] = now()
        data["visto_bueno"] = 1 if session.get("rol") == "administrador" else 0
        data["visto_bueno_por"] = session.get("usuario") if session.get("rol") == "administrador" else ""
        data["fecha_visto_bueno"] = now() if session.get("rol") == "administrador" else ""
        data["observaciones_visto_bueno"] = "Captura validada por administrador al registrar" if session.get("rol") == "administrador" else "Pendiente de visto bueno del administrador"
        conn = get_conn()
        existente = buscar_equipo_por_mac_normalizada(conn, data.get("mac"))
        if existente:
            conn.close()
            flash(f"La MAC {data.get('mac')} ya está registrada en el equipo {existente['nombre_equipo'] or existente['id']} con IP {existente['ip']}. No se creó duplicado.", "warning")
            return redirect(url_for("equipo_ver", equipo_id=existente["id"]))
        try:
            cols = list(data.keys())
            sql_cols = ", ".join(cols)
            sql_vals = ", ".join([":" + c for c in cols])
            cur = conn.execute(f"INSERT INTO equipos ({sql_cols}) VALUES ({sql_vals})", data)
            equipo_id = cur.lastrowid
            conn.commit()
            registrar_bitacora("CREAR_EQUIPO", "equipos", equipo_id, f"Equipo {data.get('nombre_equipo')} MAC {data.get('mac')}")
            flash("Equipo registrado correctamente.", "success")
            return redirect(url_for("equipo_ver", equipo_id=equipo_id))
        except Exception as e:
            flash(f"No se pudo guardar. Verifica que la MAC no esté duplicada. Detalle: {e}", "danger")
        finally:
            conn.close()
    return render_template("equipo_form.html", equipo=None, titulo="Nuevo equipo")


@app.route("/equipos/<int:equipo_id>/editar", methods=["GET", "POST"])
@roles_required("administrador", "capturador")
def equipo_editar(equipo_id):
    conn = get_conn()
    equipo = conn.execute("SELECT * FROM equipos WHERE id=?", (equipo_id,)).fetchone()
    if not equipo:
        conn.close()
        flash("Equipo no encontrado.", "danger")
        return redirect(url_for("equipos"))
    if request.method == "POST":
        data = form_equipo()
        data["id"] = equipo_id
        data["modificado_por"] = session.get("usuario")
        data["fecha_actualizacion"] = now()
        if session.get("rol") != "administrador":
            data["visto_bueno"] = 0
            data["visto_bueno_por"] = ""
            data["fecha_visto_bueno"] = ""
            data["observaciones_visto_bueno"] = "Pendiente de visto bueno por modificación de capturista"
        duplicado = buscar_equipo_por_mac_normalizada(conn, data.get("mac"), excluir_id=equipo_id)
        if duplicado:
            flash(f"La MAC {data.get('mac')} ya está registrada en otro equipo: {duplicado['nombre_equipo'] or duplicado['id']} / IP {duplicado['ip']}.", "warning")
            conn.close()
            return redirect(url_for("equipo_ver", equipo_id=duplicado["id"]))
        try:
            set_sql = ", ".join([f"{c}=:{c}" for c in data.keys() if c != "id"])
            conn.execute(f"UPDATE equipos SET {set_sql} WHERE id=:id", data)
            conn.commit()
            registrar_bitacora("MODIFICAR_EQUIPO", "equipos", equipo_id, f"Modificó datos del equipo. MAC: {data.get('mac')}")
            flash("Equipo actualizado correctamente.", "success")
            return redirect(url_for("equipo_ver", equipo_id=equipo_id))
        except Exception as e:
            flash(f"No se pudo actualizar. Detalle: {e}", "danger")
    conn.close()
    return render_template("equipo_form.html", equipo=equipo, titulo="Editar equipo")


@app.route("/equipos/<int:equipo_id>/visto_bueno", methods=["POST"])
@roles_required("administrador")
def equipo_visto_bueno(equipo_id):
    observaciones = request.form.get("observaciones_visto_bueno", "").strip() or "Validado y correcto"
    conn = get_conn()
    equipo = conn.execute("SELECT id, mac, nombre_equipo FROM equipos WHERE id=?", (equipo_id,)).fetchone()
    if not equipo:
        conn.close()
        flash("Equipo no encontrado.", "danger")
        return redirect(url_for("equipos"))
    conn.execute("""
        UPDATE equipos
        SET visto_bueno=1, visto_bueno_por=?, fecha_visto_bueno=?, observaciones_visto_bueno=?
        WHERE id=?
    """, (session.get("usuario"), now(), observaciones, equipo_id))
    conn.commit()
    conn.close()
    registrar_bitacora("VISTO_BUENO_EQUIPO", "equipos", equipo_id, f"Validó equipo {equipo['nombre_equipo'] or ''} MAC {equipo['mac']}. {observaciones}")
    flash("Equipo validado con visto bueno del administrador.", "success")
    return redirect(request.referrer or url_for("equipo_ver", equipo_id=equipo_id))


@app.route("/equipos/visto_bueno/pendientes")
@roles_required("administrador")
def equipos_pendientes_visto_bueno():
    return redirect(url_for("equipos", visto_bueno="pendiente"))


@app.route("/equipos/<int:equipo_id>/eliminar", methods=["POST"])
@roles_required("administrador")
def equipo_eliminar(equipo_id):
    conn = get_conn()
    equipo = conn.execute("SELECT mac, nombre_equipo FROM equipos WHERE id=?", (equipo_id,)).fetchone()
    conn.execute("DELETE FROM equipos WHERE id=?", (equipo_id,))
    conn.commit()
    conn.close()
    registrar_bitacora("ELIMINAR_EQUIPO", "equipos", equipo_id, f"Eliminó equipo {equipo['nombre_equipo'] if equipo else ''} MAC {equipo['mac'] if equipo else ''}")
    flash("Equipo eliminado.", "success")
    return redirect(url_for("equipos"))


def form_equipo():
    campos = [
        "mac", "ip", "dns", "grupo", "etiqueta", "usuario_control_interno",
        "nombre_equipo", "usuario_asignado", "area", "puesto", "correo", "extension_telefono",
        "tipo_computadora", "marca", "modelo", "numero_serie", "procesador", "ram", "disco",
        "sistema_operativo", "version_so", "actualizado", "programas_instalados",
        "antivirus_endpoint", "estado_antivirus", "cuenta_microsoft",
        "tiene_errores", "descripcion_error", "estado_error", "observaciones"
    ]
    data = {c: request.form.get(c, "").strip() for c in campos}
    data["mac"] = normalizar_mac(data.get("mac"))
    data["ip"] = data.get("ip", "").strip()
    for c, _label in CHECK_FIELDS:
        data[c] = 1 if request.form.get(c) == "on" else 0
    if not data["tiene_errores"]:
        data["tiene_errores"] = "No"
    return data


def buscar_equipo_por_mac_normalizada(conn, mac, excluir_id=None):
    mac_norm = normalizar_mac(mac)
    if not mac_norm:
        return None
    rows = conn.execute("SELECT id, mac, ip, nombre_equipo, usuario_asignado, area FROM equipos").fetchall()
    for r in rows:
        if excluir_id and r["id"] == excluir_id:
            continue
        if normalizar_mac(r["mac"]) == mac_norm:
            return r
    return None


def ping_ip(ip, timeout_ms=650):
    """Regresa True si la IP responde a ping. Funciona en Windows y Linux."""
    ip = str(ip)
    sistema = platform.system().lower()
    if "windows" in sistema:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        segundos = max(1, int(timeout_ms / 1000))
        cmd = ["ping", "-c", "1", "-W", str(segundos), ip]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=(timeout_ms / 1000) + 1)
        return r.returncode == 0
    except Exception:
        return False




def tcp_probe_ip(ip, puertos=(135, 139, 445, 3389, 80, 443), timeout=0.45):
    """Detecta equipos que bloquean ping pero tienen servicios comunes abiertos."""
    ip = str(ip)
    for puerto in puertos:
        try:
            with socket.create_connection((ip, puerto), timeout=timeout):
                return True
        except Exception:
            continue
    return False


def detectar_ip_activa(ip):
    """Comportamiento tipo Advanced IP Scanner: primero ICMP y después prueba TCP."""
    return ping_ip(ip) or tcp_probe_ip(ip)


def obtener_mac_wmi(ip):
    """Intenta leer la MAC real por WMI/CIM sin instalar agente.
    Funciona si el usuario actual tiene permisos y el firewall/servicios remotos lo permiten.
    """
    if "windows" not in platform.system().lower():
        return "", ""
    ps = (
        "$ip='" + str(ip).replace("'", "") + "';"
        "try {"
        "$cs=Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $ip -ErrorAction SilentlyContinue;"
        "$nics=Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -ComputerName $ip -Filter \"IPEnabled=True\" -ErrorAction Stop;"
        "$mac=($nics | Where-Object {$_.MACAddress} | Select-Object -First 1 -ExpandProperty MACAddress);"
        "$name=if($cs.Name){$cs.Name}else{''};"
        "if($mac){Write-Output ($mac + ',' + $name)}"
        "} catch {}"
    )
    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps]
    try:
        salida = subprocess.check_output(cmd, text=True, errors="ignore", timeout=6).strip()
    except Exception:
        return "", ""
    if not salida:
        return "", ""
    line = salida.splitlines()[0].strip()
    parts = [x.strip() for x in line.split(',', 1)]
    mac = normalizar_mac(parts[0] if parts else "")
    host = parts[1] if len(parts) > 1 else ""
    return mac, host

def normalizar_mac(mac):
    """Normaliza una MAC a formato AA:BB:CC:DD:EE:FF para comparar mejor."""
    mac = (mac or "").strip().upper()
    if not mac:
        return ""
    partes = re.findall(r"[0-9A-F]{2}", mac)
    if len(partes) >= 6:
        return ":".join(partes[:6])
    return mac.replace("-", ":")


def limpiar_cache_arp():
    """Limpia la caché ARP para evitar MAC antiguas. Si Windows pide permisos de admin, continúa sin detener el escaneo."""
    sistema = platform.system().lower()
    comandos = [["arp", "-d", "*"]] if "windows" in sistema else [["ip", "-s", "-s", "neigh", "flush", "all"]]
    for cmd in comandos:
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6, shell=("windows" in sistema and cmd[0] == "arp"))
        except Exception:
            pass


def obtener_hostname(ip):
    """Intenta resolver el nombre del equipo por DNS/reverse lookup."""
    try:
        host = socket.gethostbyaddr(str(ip))[0]
        return host.split(".")[0]
    except Exception:
        return ""


def obtener_tabla_arp():
    """Obtiene IP -> MAC desde la tabla ARP local."""
    tabla = {}
    try:
        salida = subprocess.check_output(["arp", "-a"], text=True, errors="ignore", timeout=8)
    except Exception:
        return tabla
    patron = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
    for ip, mac in patron.findall(salida):
        tabla[ip.strip()] = normalizar_mac(mac)
    return tabla


def obtener_tabla_get_netneighbor():
    """Obtiene IP -> MAC usando PowerShell Get-NetNeighbor cuando está disponible."""
    tabla = {}
    if "windows" not in platform.system().lower():
        return tabla
    cmd = [
        "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
        "Get-NetNeighbor -AddressFamily IPv4 | Where-Object {$_.LinkLayerAddress -match '^[0-9A-Fa-f-]{17}$'} | Select-Object -Property IPAddress,LinkLayerAddress | ConvertTo-Csv -NoTypeInformation"
    ]
    try:
        salida = subprocess.check_output(cmd, text=True, errors="ignore", timeout=12)
    except Exception:
        return tabla
    for line in salida.splitlines()[1:]:
        parts = [x.strip().strip('"') for x in line.split(',')]
        if len(parts) >= 2:
            ip, mac = parts[0], normalizar_mac(parts[1])
            if ip and mac:
                tabla[ip] = mac
    return tabla


def obtener_nbtstat(ip):
    """Intenta obtener MAC y nombre NetBIOS por IP."""
    if "windows" not in platform.system().lower():
        return "", ""
    try:
        salida = subprocess.check_output(["nbtstat", "-A", str(ip)], text=True, errors="ignore", timeout=4)
    except Exception:
        return "", ""
    mac = ""
    host = ""
    m = re.search(r"MAC Address\s*=\s*([0-9A-Fa-f-]{17})", salida)
    if m:
        mac = normalizar_mac(m.group(1))
    for line in salida.splitlines():
        # Primer nombre UNIQUE suele ser el hostname NetBIOS
        if "<00>" in line and "UNIQUE" in line.upper():
            host = line.split("<00>")[0].strip()
            break
    return mac, host


OUI_FABRICANTES = {
    "00:15:5D": "Microsoft/Hyper-V", "00:1A:4B": "Hewlett Packard", "00:21:5A": "HP",
    "3C:52:82": "Intel", "F4:39:09": "Hewlett Packard", "E0:D5:5E": "HP",
    "D8:9E:F3": "Dell", "B8:CA:3A": "Dell", "00:1E:4F": "Dell",
    "10:7B:44": "ASUS", "F8:32:E4": "ASUS", "50:EB:F6": "ASUS",
    "3C:97:0E": "Lenovo", "B8:88:E3": "Lenovo", "E4:A7:A0": "Lenovo",
    "F0:18:98": "Apple", "A4:83:E7": "Apple", "AC:DE:48": "Apple",
    "C8:5B:76": "Samsung", "18:3D:A2": "Samsung", "00:16:6F": "Samsung",
    "00:E0:4C": "Realtek", "D8:CB:8A": "Micro-Star/MSI", "4C:CC:6A": "Micro-Star/MSI",
    "00:50:56": "VMware", "00:0C:29": "VMware", "00:05:69": "VMware",
}


def detectar_fabricante(mac):
    mac = normalizar_mac(mac)
    if not mac or len(mac) < 8:
        return ""
    return OUI_FABRICANTES.get(mac[:8], "No identificado")


def obtener_equipos_registrados(conn):
    rows = conn.execute("SELECT id, ip, mac, nombre_equipo, usuario_asignado, area, tipo_computadora FROM equipos").fetchall()
    por_ip = {}
    por_mac = {}
    for r in rows:
        dato = {
            "id": r["id"],
            "ip": str(r["ip"] or "").strip(),
            "mac": normalizar_mac(r["mac"]),
            "nombre_equipo": r["nombre_equipo"],
            "usuario_asignado": r["usuario_asignado"],
            "area": r["area"],
            "tipo_computadora": r["tipo_computadora"],
        }
        if dato["ip"]:
            por_ip[dato["ip"]] = dato
        if dato["mac"]:
            por_mac[dato["mac"]] = dato
    return por_ip, por_mac


def escanear_segmento(segmento):
    try:
        red = ipaddress.ip_network(segmento.strip(), strict=False)
    except Exception:
        raise ValueError("Segmento inválido. Usa formato CIDR, por ejemplo: 192.168.1.0/24")

    total_hosts = red.num_addresses - (2 if red.version == 4 and red.prefixlen < 31 else 0)
    if total_hosts > 1024:
        raise ValueError("Por seguridad, usa segmentos de máximo 1024 hosts. Ejemplo recomendado: /24")

    hosts = [str(ip) for ip in red.hosts()]
    conn = get_conn()
    registradas_por_ip, registradas_por_mac = obtener_equipos_registrados(conn)
    conn.close()

    limpiar_cache_arp()
    time.sleep(0.25)

    activos = set()
    hostnames = {}
    max_workers = min(100, max(8, len(hosts)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futuros = {executor.submit(detectar_ip_activa, ip): ip for ip in hosts}
        for f in as_completed(futuros):
            ip = futuros[f]
            try:
                if f.result():
                    activos.add(ip)
            except Exception:
                pass

    # Pequeña pausa para que Windows termine de escribir la tabla ARP.
    time.sleep(0.35)
    tabla_arp = obtener_tabla_arp()
    tabla_ps = obtener_tabla_get_netneighbor()

    resultados = []
    for ip in hosts:
        activa = ip in activos
        mac_detectada = normalizar_mac(tabla_ps.get(ip) or tabla_arp.get(ip) or "")
        host = obtener_hostname(ip) if activa else ""

        # Motor avanzado: usa varios caminos de detección y conserva el mejor dato disponible.
        if activa and not mac_detectada:
            mac_nbt, host_nbt = obtener_nbtstat(ip)
            mac_detectada = normalizar_mac(mac_nbt)
            host = host or host_nbt

        # Para otros segmentos/VLAN, intenta WMI/CIM sin instalar nada en el equipo remoto.
        # Solo funcionará si hay permisos, firewall y servicios remotos disponibles.
        if activa and (not mac_detectada or not host):
            mac_wmi, host_wmi = obtener_mac_wmi(ip)
            mac_detectada = mac_detectada or normalizar_mac(mac_wmi)
            host = host or host_wmi

        if activa and not host:
            _mac_nbt, host_nbt = obtener_nbtstat(ip)
            host = host_nbt or host

        reg_ip = registradas_por_ip.get(ip)
        reg_mac = registradas_por_mac.get(mac_detectada) if mac_detectada else None
        reg = reg_mac or reg_ip
        cambio_ip = bool(reg_mac and reg_mac.get("ip") and reg_mac.get("ip") != ip)

        if reg and activa and cambio_ip:
            estado = "MAC registrada con IP diferente"
            clase = "badge-warning"
        elif reg and activa:
            estado = "Ocupada registrada"
            clase = "badge-ok"
        elif reg and not activa:
            estado = "Registrada sin respuesta"
            clase = "badge-warning"
        elif not reg and activa:
            estado = "Activa no registrada"
            clase = "badge-error"
        else:
            estado = "Libre"
            clase = "badge-free"

        resultados.append({
            "ip": ip,
            "activa": "Sí" if activa else "No",
            "registrada": "Sí" if reg else "No",
            "estado": estado,
            "clase": clase,
            "equipo_id": reg["id"] if reg else None,
            "mac": mac_detectada or (reg["mac"] if reg else ""),
            "mac_detectada": mac_detectada,
            "mac_registrada": reg["mac"] if reg else "",
            "ip_registrada": reg["ip"] if reg else "",
            "cambio_ip": "Sí" if cambio_ip else "No",
            "hostname_detectado": host,
            "fabricante": detectar_fabricante(mac_detectada or (reg["mac"] if reg else "")),
            "nombre_equipo": reg["nombre_equipo"] if reg else host,
            "usuario_asignado": reg["usuario_asignado"] if reg else "",
            "area": reg["area"] if reg else "",
            "tipo_computadora": reg["tipo_computadora"] if reg else "",
        })
    return resultados


@app.route("/ip_scan", methods=["GET", "POST"])
@roles_required("administrador")
def ip_scan():
    segmento = request.values.get("segmento", "").strip()
    accion = request.values.get("accion", "escanear")
    resultados = []
    resumen = {"total": 0, "libres": 0, "ocupadas_registradas": 0, "activas_no_registradas": 0, "registradas_sin_respuesta": 0, "ip_cambiada": 0, "en_linea": 0, "fuera_linea": 0, "equipos_nuevos": 0}
    if request.method == "POST" or segmento:
        try:
            resultados = escanear_segmento(segmento)
            resumen["total"] = len(resultados)
            resumen["libres"] = sum(1 for r in resultados if r["estado"] == "Libre")
            resumen["ocupadas_registradas"] = sum(1 for r in resultados if r["estado"] == "Ocupada registrada")
            resumen["activas_no_registradas"] = sum(1 for r in resultados if r["estado"] == "Activa no registrada")
            resumen["registradas_sin_respuesta"] = sum(1 for r in resultados if r["estado"] == "Registrada sin respuesta")
            resumen["ip_cambiada"] = sum(1 for r in resultados if r["estado"] == "MAC registrada con IP diferente")
            resumen["en_linea"] = sum(1 for r in resultados if r["activa"] == "Sí")
            resumen["fuera_linea"] = sum(1 for r in resultados if r["registrada"] == "Sí" and r["activa"] == "No")
            resumen["equipos_nuevos"] = resumen["activas_no_registradas"]
            registrar_bitacora("IP_SCAN_V9", "equipos", None, f"Escaneo v8 de segmento {segmento}")
            if accion == "exportar":
                return exportar_ip_scan(segmento, resultados, resumen)
        except Exception as e:
            flash(str(e), "danger")
    return render_template("ip_scan.html", segmento=segmento, resultados=resultados, resumen=resumen)


def exportar_ip_scan(segmento, resultados, resumen):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "IP Scan v9"
    ws.append(["Segmento", segmento, "Total", resumen["total"], "En línea", resumen.get("en_linea", 0), "IP cambiada", resumen.get("ip_cambiada", 0)])
    ws.append([])
    ws.append(["IP detectada", "IP registrada", "Cambio IP", "Estado", "Responde ping", "Registrada", "MAC detectada", "MAC registrada", "Hostname", "Fabricante", "Equipo", "Usuario", "Área", "Tipo"])
    for r in resultados:
        ws.append([r["ip"], r.get("ip_registrada", ""), r.get("cambio_ip", "No"), r["estado"], r["activa"], r["registrada"], r.get("mac_detectada", ""), r.get("mac_registrada", ""), r.get("hostname_detectado", ""), r.get("fabricante", ""), r["nombre_equipo"], r["usuario_asignado"], r["area"], r["tipo_computadora"]])
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = 24
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    registrar_bitacora("EXPORTAR_IP_SCAN_V9", "equipos", None, f"Exportó escaneo v9 de segmento {segmento}")
    return send_file(bio, as_attachment=True, download_name="ip_scan_segmento_v9.xlsx", mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.route("/equipos/<int:equipo_id>/actualizar_ip", methods=["POST"])
@roles_required("administrador")
def equipo_actualizar_ip(equipo_id):
    nueva_ip = request.form.get("nueva_ip", "").strip()
    if not nueva_ip:
        flash("No se recibió la nueva IP.", "danger")
        return redirect(request.referrer or url_for("ip_scan"))
    conn = get_conn()
    equipo = conn.execute("SELECT id, ip, mac, nombre_equipo FROM equipos WHERE id=?", (equipo_id,)).fetchone()
    if not equipo:
        conn.close()
        flash("Equipo no encontrado.", "danger")
        return redirect(request.referrer or url_for("ip_scan"))
    ip_anterior = equipo["ip"]
    conn.execute("UPDATE equipos SET ip=?, modificado_por=?, fecha_actualizacion=?, visto_bueno=1, visto_bueno_por=?, fecha_visto_bueno=?, observaciones_visto_bueno=? WHERE id=?",
                 (nueva_ip, session.get("usuario"), now(), session.get("usuario"), now(), f"IP actualizada desde Scan IP v9. Antes: {ip_anterior}. Ahora: {nueva_ip}", equipo_id))
    conn.commit()
    conn.close()
    registrar_bitacora("ACTUALIZAR_IP_SCAN_V9", "equipos", equipo_id, f"Actualizó IP por MAC {equipo['mac']}: {ip_anterior} -> {nueva_ip}")
    flash(f"IP actualizada: {ip_anterior} -> {nueva_ip}", "success")
    return redirect(request.referrer or url_for("equipo_ver", equipo_id=equipo_id))


@app.route("/usuarios")
@roles_required("administrador")
def usuarios():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM usuarios ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("usuarios.html", usuarios=rows)


@app.route("/usuarios/nuevo", methods=["GET", "POST"])
@roles_required("administrador")
def usuario_nuevo():
    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        usuario = request.form.get("usuario", "").strip()
        password = request.form.get("password", "").strip()
        rol = request.form.get("rol", "consultor")
        activo = 1 if request.form.get("activo") == "on" else 0
        if rol not in ROLES or not nombre or not usuario or not password:
            flash("Completa nombre, usuario, contraseña y rol válido.", "danger")
        else:
            conn = get_conn()
            try:
                cur = conn.execute("INSERT INTO usuarios (nombre, usuario, password_hash, rol, activo, fecha_creacion) VALUES (?, ?, ?, ?, ?, ?)",
                             (nombre, usuario, generate_password_hash(password), rol, activo, now()))
                conn.commit()
                registrar_bitacora("CREAR_USUARIO", "usuarios", cur.lastrowid, f"Usuario creado: {usuario} rol {rol}")
                flash("Usuario creado correctamente.", "success")
                return redirect(url_for("usuarios"))
            except Exception as e:
                flash(f"No se pudo crear usuario. Detalle: {e}", "danger")
            finally:
                conn.close()
    return render_template("usuario_form.html", user=None, titulo="Nuevo usuario")


@app.route("/usuarios/<int:user_id>/editar", methods=["GET", "POST"])
@roles_required("administrador")
def usuario_editar(user_id):
    conn = get_conn()
    user = conn.execute("SELECT * FROM usuarios WHERE id=?", (user_id,)).fetchone()
    if not user:
        conn.close()
        flash("Usuario no encontrado.", "danger")
        return redirect(url_for("usuarios"))
    if request.method == "POST":
        nombre = request.form.get("nombre", "").strip()
        usuario = request.form.get("usuario", "").strip()
        password = request.form.get("password", "").strip()
        rol = request.form.get("rol", "consultor")
        activo = 1 if request.form.get("activo") == "on" else 0
        try:
            if password:
                conn.execute("UPDATE usuarios SET nombre=?, usuario=?, password_hash=?, rol=?, activo=? WHERE id=?",
                             (nombre, usuario, generate_password_hash(password), rol, activo, user_id))
            else:
                conn.execute("UPDATE usuarios SET nombre=?, usuario=?, rol=?, activo=? WHERE id=?",
                             (nombre, usuario, rol, activo, user_id))
            conn.commit()
            registrar_bitacora("MODIFICAR_USUARIO", "usuarios", user_id, f"Usuario modificado: {usuario} rol {rol}")
            flash("Usuario actualizado correctamente.", "success")
            return redirect(url_for("usuarios"))
        except Exception as e:
            flash(f"No se pudo actualizar usuario. Detalle: {e}", "danger")
    conn.close()
    return render_template("usuario_form.html", user=user, titulo="Editar usuario")


@app.route("/usuarios/<int:user_id>/eliminar", methods=["POST"])
@roles_required("administrador")
def usuario_eliminar(user_id):
    if user_id == session.get("user_id"):
        flash("No puedes eliminar tu propio usuario activo.", "danger")
        return redirect(url_for("usuarios"))
    conn = get_conn()
    user = conn.execute("SELECT usuario FROM usuarios WHERE id=?", (user_id,)).fetchone()
    conn.execute("DELETE FROM usuarios WHERE id=?", (user_id,))
    conn.commit()
    conn.close()
    registrar_bitacora("ELIMINAR_USUARIO", "usuarios", user_id, f"Usuario eliminado: {user['usuario'] if user else ''}")
    flash("Usuario eliminado.", "success")
    return redirect(url_for("usuarios"))


@app.route("/bitacora")
@roles_required("administrador")
def bitacora():
    q = request.args.get("q", "").strip()
    conn = get_conn()
    if q:
        like = f"%{q}%"
        rows = conn.execute("""
            SELECT * FROM bitacora
            WHERE usuario LIKE ? OR accion LIKE ? OR detalle LIKE ? OR ip_origen LIKE ?
            ORDER BY id DESC LIMIT 500
        """, (like, like, like, like)).fetchall()
    else:
        rows = conn.execute("SELECT * FROM bitacora ORDER BY id DESC LIMIT 500").fetchall()
    conn.close()
    return render_template("bitacora.html", rows=rows, q=q)


@app.route("/exportar")
@login_required
def exportar():
    filtros = filtros_equipos_desde_request()
    conn = get_conn()
    rows = aplicar_filtros_equipos(conn, filtros) if request.args else conn.execute("SELECT * FROM equipos ORDER BY id DESC").fetchall()
    conn.close()
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Inventario"
    headers = [
        "Visto bueno", "Validado por", "Fecha validación", "Observaciones validación",
        "MAC", "IP", "DNS", "Grupo", "Etiqueta", "Usuario control interno", "Equipo", "Usuario asignado", "Área", "Puesto", "Correo", "Extensión teléfono",
        "Tipo", "Marca", "Modelo", "Número de serie", "Procesador", "RAM", "Disco", "SO", "Versión SO",
        "Actualizado", "Antivirus", "Estado antivirus", "Cuenta Microsoft", "Errores", "Estado error",
        *[label for _campo, label in CHECK_FIELDS],
        "Creado por", "Modificado por", "Fecha registro", "Fecha actualización", "Programas", "Descripción error", "Observaciones"
    ]
    ws.append(headers)
    for r in rows:
        ws.append([
            "Sí" if r["visto_bueno"] else "Pendiente", r["visto_bueno_por"], r["fecha_visto_bueno"], r["observaciones_visto_bueno"],
            r["mac"], r["ip"], r["dns"], r["grupo"], r["etiqueta"], r["usuario_control_interno"], r["nombre_equipo"], r["usuario_asignado"], r["area"], r["puesto"], r["correo"], r["extension_telefono"],
            r["tipo_computadora"], r["marca"], r["modelo"], r["numero_serie"], r["procesador"], r["ram"], r["disco"], r["sistema_operativo"], r["version_so"],
            r["actualizado"], r["antivirus_endpoint"], r["estado_antivirus"], r["cuenta_microsoft"], r["tiene_errores"], r["estado_error"],
            *[("Sí" if r[c] else "No") for c, _ in CHECK_FIELDS],
            r["creado_por"], r["modificado_por"], r["fecha_registro"], r["fecha_actualizacion"], r["programas_instalados"], r["descripcion_error"], r["observaciones"]
        ])
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = 22
    bio = BytesIO()
    wb.save(bio)
    bio.seek(0)
    detalle = "Exportó inventario filtrado a Excel" if request.args else "Exportó inventario completo a Excel"
    registrar_bitacora("EXPORTAR_EXCEL", "equipos", None, detalle)
    filename = "inventario_filtrado_v7.xlsx" if request.args else "inventario_computadoras_v7.xlsx"
    return send_file(bio, as_attachment=True, download_name=filename, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
