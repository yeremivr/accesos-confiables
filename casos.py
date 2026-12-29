"""Los 46 casos: qué debería pasar en cada situación. Todos los datos son inventados."""

# Situación, origen, destino, servicio, ¿debe pasar?
RED = [
    ("Cliente desde Internet llega al WAF", "internet", "waf", "https", True),
    ("Internet intenta llegar directo a la base de datos", "internet", "bd", "sql", False),
    ("La API consulta la base de datos", "web_api", "bd", "sql", True),
    ("La API envía una transferencia al core", "web_api", "core", "transferencia", True),
    ("La API comprometida intenta llegar al directorio", "web_api", "idp_central", "autenticacion", False),
    ("La API pide su clave al gestor de secretos", "web_api", "secretos", "api_kms", True),
    ("La API valida el token de un cliente", "web_api", "idp_clientes_almacen", "oidc", True),
    ("PC de agencia inicia sesión", "pc_agencia", "idp_central", "autenticacion", True),
    ("PC de agencia resuelve nombres", "pc_agencia", "infra", "dns", True),
    ("PC de agencia intenta llegar a la base de datos", "pc_agencia", "bd", "sql", False),
    ("PC de agencia intenta leer el KMS", "pc_agencia", "kms", "api_kms", False),
    ("Analista abre sus solicitudes", "pc_analista", "app_solicitudes", "https", True),
    ("Analista intenta consultar la base directamente", "pc_analista", "bd", "sql", False),
    ("Wi-Fi de invitados intenta llegar a un cajero", "invitado", "cajero", "https", False),
    ("Cajero intenta llegar a los respaldos", "cajero", "respaldos", "backup", False),
    ("Cajero habla con su servidor", "cajero", "srv_cajeros", "iso8583", True),
    ("La base de datos se replica al sitio alterno", "bd", "arequipa", "replicacion", True),
    ("El motor de políticas envía una decisión al NAC", "pdp", "nac", "politica", True),
    ("Un servidor de producción intenta borrar respaldos", "srv_produccion", "respaldos", "smb", False),
    ("La API envía sus registros al SIEM", "web_api", "siem", "syslog_tls", True),
    ("El core se autentica contra el directorio", "core", "idp_central", "autenticacion", True),
]

CELULAR = {"mfa": True, "dispositivo_vinculado": True, "firma_transaccion": True, "limite_diario": 2000}

# Situación, sujeto, recurso, contexto, decisión esperada
IDENTIDAD = [
    ("Atacante con clave y SMS robados, desde otro celular", "cliente", "transferencia",
     {**CELULAR, "dispositivo_vinculado": False, "monto": 500}, "DENEGAR"),
    ("Cliente transfiere desde su celular vinculado", "cliente", "transferencia",
     {**CELULAR, "monto": 500}, "PERMITIR"),
    ("Cliente engañado supera el límite diario", "cliente", "transferencia",
     {**CELULAR, "monto": 9000}, "DENEGAR"),
    ("Ex trabajador una semana después del cese", "agencia", "core_modulo",
     {"mfa": True, "cuenta_activa": False, "horario": True}, "DENEGAR"),
    ("Personal de agencia con el EDR apagado", "agencia", "core_modulo",
     {"mfa": True, "horario": True, "postura": "no_conforme"}, "DENEGAR_Y_REMEDIAR"),
    ("Personal de agencia conforme y en horario", "agencia", "core_modulo",
     {"mfa": True, "horario": True}, "PERMITIR"),
    ("Administrador entra a la base sin aprobación", "administrador", "bd",
     {"mfa": True, "via": "pam", "horas": 2}, "DENEGAR"),
    ("Administrador aprobado, por PAM, dos horas", "administrador", "bd",
     {"mfa": True, "via": "pam", "horas": 2, "aprobado": True}, "PERMITIR_TEMPORAL"),
    ("Proveedor fuera de una ventana aprobada", "proveedor", "app_mantenimiento",
     {"mfa": True, "via": "ztna", "horas": 4}, "DENEGAR"),
    ("Proveedor pide doce horas de acceso", "proveedor", "app_mantenimiento",
     {"mfa": True, "via": "ztna", "horas": 12, "aprobado": True}, "DENEGAR"),
    ("Analista abre una solicitud que no le asignaron", "analista", "solicitud_asignada",
     {"mfa": True}, "DENEGAR"),
    ("Marketing pide la copia sin enmascarar", "marketing", "copia_nube", {"mfa": True}, "DENEGAR"),
    ("Una impresora pide entrar al core", "impresora", "core_modulo", {"mfa": True}, "DENEGAR"),
]

# Situación, equipo, red asignada
EQUIPOS = [
    ("Laptop desconocida en un puerto de agencia", {"tipo": "laptop"}, "sin_red"),
    ("PC con certificado pero sin parches", {"tipo": "pc", "certificado": True}, "remediacion"),
    ("Cajero inventariado en su puerto dedicado",
     {"tipo": "cajero", "inventariado": True, "puerto_dedicado": True}, "cajeros_region"),
    ("Laptop de un proveedor en la agencia", {"tipo": "laptop", "proveedor": True}, "sin_red"),
]

DNI = "45871236"
ARCHIVO = " ".join(str(10_000_000 + i) for i in range(5000))

# Situación, texto que sale, etapa de despliegue, respuesta esperada
SALIDA = [
    ("Salen 5000 DNI por correo, etapa 1", ARCHIVO, 1, "REGISTRAR"),
    ("Salen 5000 DNI por correo, etapa 2", ARCHIVO, 2, "ADVERTIR"),
    ("Salen 5000 DNI por correo, etapa 3", ARCHIVO, 3, "BLOQUEAR"),
    ("Sale un correo con un solo DNI", DNI, 3, "PERMITIR"),
]
