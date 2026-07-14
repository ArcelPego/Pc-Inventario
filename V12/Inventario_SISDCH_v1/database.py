import sqlite3
from pathlib import Path
from datetime import datetime
from werkzeug.security import generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "inventario_web.db"


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def add_column_if_missing(cur, table, column, definition):
    cur.execute(f"PRAGMA table_info({table})")
    cols = [r[1] for r in cur.fetchall()]
    if column not in cols:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db():
    conn = get_conn()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS usuarios (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nombre TEXT NOT NULL,
        usuario TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        rol TEXT NOT NULL CHECK(rol IN ('administrador','capturador','consultor')),
        activo INTEGER NOT NULL DEFAULT 1,
        fecha_creacion TEXT NOT NULL
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS equipos (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mac TEXT UNIQUE NOT NULL,
        ip TEXT NOT NULL,
        dns TEXT,
        grupo TEXT,
        etiqueta TEXT,
        usuario_control_interno TEXT,
        nombre_equipo TEXT,
        usuario_asignado TEXT,
        area TEXT,
        puesto TEXT,
        correo TEXT,
        extension_telefono TEXT,
        tipo_computadora TEXT,
        marca TEXT,
        modelo TEXT,
        numero_serie TEXT,
        procesador TEXT,
        ram TEXT,
        disco TEXT,
        sistema_operativo TEXT,
        version_so TEXT,
        actualizado TEXT,
        programas_instalados TEXT,
        antivirus_endpoint TEXT,
        usuario_antivirus TEXT,
        estado_antivirus TEXT,
        cuenta_microsoft TEXT,
        tiene_errores TEXT DEFAULT 'No',
        descripcion_error TEXT,
        estado_error TEXT DEFAULT 'Sin error',
        observaciones TEXT,
        chk_windows INTEGER DEFAULT 0,
        chk_defender INTEGER DEFAULT 0,
        chk_primeras_actualizaciones INTEGER DEFAULT 0,
        chk_memoria_virtual INTEGER DEFAULT 0,
        chk_ext_particion INTEGER DEFAULT 0,
        chk_pwd_no_caduca INTEGER DEFAULT 0,
        chk_tipo_letra INTEGER DEFAULT 0,
        chk_office INTEGER DEFAULT 0,
        chk_visio INTEGER DEFAULT 0,
        chk_project INTEGER DEFAULT 0,
        chk_primer_punto_restauracion INTEGER DEFAULT 0,
        chk_grupo_trabajo INTEGER DEFAULT 0,
        chk_activacion_windows INTEGER DEFAULT 0,
        chk_activacion_office INTEGER DEFAULT 0,
        chk_acrobat_reader INTEGER DEFAULT 0,
        chk_segundas_actualizaciones INTEGER DEFAULT 0,
        chk_java_rac INTEGER DEFAULT 0,
        chk_creacion_usuario INTEGER DEFAULT 0,
        chk_usuario_rac_escritorio INTEGER DEFAULT 0,
        chk_pruebas_usuario INTEGER DEFAULT 0,
        chk_etiqueta_check INTEGER DEFAULT 0,
        chk_tag_ns INTEGER DEFAULT 0,
        chk_pass_setup INTEGER DEFAULT 0,
        chk_escritorio_remoto INTEGER DEFAULT 0,
        chk_pass_sisdch INTEGER DEFAULT 0,
        chk_boot_solo_data INTEGER DEFAULT 0,
        chk_opera_chrome_firefox INTEGER DEFAULT 0,
        chk_endpoint INTEGER DEFAULT 0,
        chk_cuenta_microsoft_off INTEGER DEFAULT 0,
        chk_radmin_server INTEGER DEFAULT 0,
        creado_por TEXT,
        modificado_por TEXT,
        fecha_registro TEXT NOT NULL,
        fecha_actualizacion TEXT,
        visto_bueno INTEGER DEFAULT 0,
        visto_bueno_por TEXT,
        fecha_visto_bueno TEXT,
        observaciones_visto_bueno TEXT
    )
    """)

    # Migración automática para bases v2 existentes
    nuevos_campos = {
        "dns": "TEXT",
        "grupo": "TEXT",
        "etiqueta": "TEXT",
        "usuario_control_interno": "TEXT",
        "extension_telefono": "TEXT",
        "modificado_por": "TEXT",
        "chk_windows": "INTEGER DEFAULT 0",
        "chk_defender": "INTEGER DEFAULT 0",
        "chk_primeras_actualizaciones": "INTEGER DEFAULT 0",
        "chk_memoria_virtual": "INTEGER DEFAULT 0",
        "chk_ext_particion": "INTEGER DEFAULT 0",
        "chk_pwd_no_caduca": "INTEGER DEFAULT 0",
        "chk_tipo_letra": "INTEGER DEFAULT 0",
        "chk_office": "INTEGER DEFAULT 0",
        "chk_visio": "INTEGER DEFAULT 0",
        "chk_project": "INTEGER DEFAULT 0",
        "chk_primer_punto_restauracion": "INTEGER DEFAULT 0",
        "chk_grupo_trabajo": "INTEGER DEFAULT 0",
        "chk_activacion_windows": "INTEGER DEFAULT 0",
        "chk_activacion_office": "INTEGER DEFAULT 0",
        "chk_acrobat_reader": "INTEGER DEFAULT 0",
        "chk_segundas_actualizaciones": "INTEGER DEFAULT 0",
        "chk_java_rac": "INTEGER DEFAULT 0",
        "chk_creacion_usuario": "INTEGER DEFAULT 0",
        "chk_usuario_rac_escritorio": "INTEGER DEFAULT 0",
        "chk_pruebas_usuario": "INTEGER DEFAULT 0",
        "chk_etiqueta_check": "INTEGER DEFAULT 0",
        "chk_tag_ns": "INTEGER DEFAULT 0",
        "chk_pass_setup": "INTEGER DEFAULT 0",
        "chk_escritorio_remoto": "INTEGER DEFAULT 0",
        "chk_pass_sisdch": "INTEGER DEFAULT 0",
        "chk_boot_solo_data": "INTEGER DEFAULT 0",
        "chk_opera_chrome_firefox": "INTEGER DEFAULT 0",
        "chk_endpoint": "INTEGER DEFAULT 0",
        "chk_cuenta_microsoft_off": "INTEGER DEFAULT 0",
        "chk_radmin_server": "INTEGER DEFAULT 0",
        "visto_bueno": "INTEGER DEFAULT 0",
        "visto_bueno_por": "TEXT",
        "fecha_visto_bueno": "TEXT",
        "observaciones_visto_bueno": "TEXT",
    }
    for col, definition in nuevos_campos.items():
        add_column_if_missing(cur, "equipos", col, definition)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS bitacora (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fecha TEXT NOT NULL,
        usuario_id INTEGER,
        usuario TEXT,
        rol TEXT,
        accion TEXT NOT NULL,
        tabla TEXT,
        registro_id INTEGER,
        detalle TEXT,
        ip_origen TEXT
    )
    """)

    cur.execute("SELECT COUNT(*) AS total FROM usuarios")
    if cur.fetchone()["total"] == 0:
        cur.execute(
            "INSERT INTO usuarios (nombre, usuario, password_hash, rol, activo, fecha_creacion) VALUES (?, ?, ?, ?, ?, ?)",
            ("Administrador", "admin", generate_password_hash("admin123"), "administrador", 1, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        )

    conn.commit()
    conn.close()
