"""Políticas de acceso de un banco ficticio, escritas como código."""
import os
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ANY = "*"

# Orden, origen, destino, servicio, acción. Gana la primera regla que coincide.
REGLAS_V2 = [
    (1, {"internet"}, "waf", "https", "PERMITIR"),
    (2, {"waf"}, "web_api", "https", "PERMITIR"),
    (3, {"web_api"}, "bd", "sql", "PERMITIR"),
    (4, {"web_api"}, "core", "transferencia", "PERMITIR"),
    (5, {"web_api"}, "idp_clientes_almacen", "oidc", "PERMITIR"),
    (6, {"web_api", "core", "srv_respaldo"}, {"kms", "secretos"}, "api_kms", "PERMITIR"),
    (7, {"core"}, "bd", "sql", "PERMITIR"),
    (8, {"pc_agencia", "servidor"}, "idp_central", "autenticacion", "PERMITIR"),
    (9, {"pc_agencia", "servidor", "cajero"}, "infra", {"dns", "ntp"}, "PERMITIR"),
    (10, {"mdm"}, {"pc_agencia", "servidor"}, "parches", "PERMITIR"),
    (11, {"pdp"}, {"fw_interno", "ztna", "nac"}, "politica", "PERMITIR"),
    (12, {"pc_agencia"}, "core", "modulo", "PERMITIR"),
    (13, {"pc_analista"}, "app_solicitudes", "https", "PERMITIR"),
    (14, {"cajero"}, "srv_cajeros", "iso8583", "PERMITIR"),
    (15, {"srv_cajeros"}, "core", "autorizacion", "PERMITIR"),
    (16, {"pam"}, "srv_destino", "admin", "PERMITIR_TEMPORAL"),
    (17, {"servidor", "pc_agencia"}, "siem", "syslog_tls", "PERMITIR"),
    (18, {"srv_respaldo"}, "respaldos", "backup", "PERMITIR"),
    (19, {"bd", "core", "idp_central", "idp_clientes_almacen", "secretos"}, "arequipa",
     "replicacion", "PERMITIR"),
    (20, {"cajero", "invitado", "pc_agencia", "pc_analista", "web_api"},
     {"bd", "respaldos", "pam", "idp_central", "kms"}, ANY, "DENEGAR"),
    (21, {ANY}, ANY, ANY, "DENEGAR"),
]

# La corrección: la DMZ deja de contar como servidor interno.
CAMBIOS_V3 = {
    8: {"pc_agencia", "servidor_interno"},
    17: {"servidor_interno", "servidor_dmz", "pc_agencia"},
}
REGLAS_V3 = [(n, CAMBIOS_V3.get(n, o), d, s, a) for n, o, d, s, a in REGLAS_V2]
REGLAS = {"v2": REGLAS_V2, "v3": REGLAS_V3}

INTERNOS = ("core", "bd", "srv_cajeros", "srv_respaldo", "srv_produccion")
GRUPOS = {
    "v2": {**{s: {"servidor"} for s in INTERNOS}, "web_api": {"servidor"}},
    "v3": {**{s: {"servidor", "servidor_interno"} for s in INTERNOS}, "web_api": {"servidor_dmz"}},
}


def _coincide(valores, patron):
    patron = patron if isinstance(patron, set) else {patron}
    return ANY in patron or bool(valores & patron)


def evaluar_firewall(origen, destino, servicio, version="v3"):
    """Devuelve la acción y el número de la regla que decidió."""
    grupos = GRUPOS[version]
    origenes = {origen} | grupos.get(origen, set())
    destinos = {destino} | grupos.get(destino, set())
    for numero, desde, hacia, puerto, accion in REGLAS[version]:
        if _coincide(origenes, desde) and _coincide(destinos, hacia) and _coincide({servicio}, puerto):
            return accion, numero
    return "DENEGAR", None


def decidir_acceso(sujeto, recurso, ctx):
    """Motor de políticas: lo que nadie autorizó, se deniega."""
    if not ctx.get("cuenta_activa", True) or not ctx.get("mfa"):
        return "DENEGAR"
    postura = ctx.get("postura", "conforme")
    if sujeto in {"agencia", "analista", "marketing"} and postura == "no_conforme":
        return "DENEGAR_Y_REMEDIAR"
    if sujeto == "agencia" and recurso == "core_modulo":
        return "PERMITIR" if ctx.get("horario") else "PERMITIR_LIMITADO"
    if sujeto == "analista" and recurso == "solicitud_asignada":
        return "PERMITIR" if ctx.get("asignada") else "DENEGAR"
    if sujeto == "marketing" and recurso == "copia_nube":
        return "PERMITIR" if ctx.get("enmascarada") else "DENEGAR"
    if sujeto == "administrador" and recurso == "bd":
        return _temporal(ctx, horas=2, via="pam")
    if sujeto == "proveedor" and recurso == "app_mantenimiento":
        return _temporal(ctx, horas=8, via="ztna")
    if sujeto == "cliente" and recurso == "transferencia":
        if not ctx.get("dispositivo_vinculado") or not ctx.get("firma_transaccion"):
            return "DENEGAR"
        return "PERMITIR" if ctx.get("monto", 0) <= ctx.get("limite_diario", 0) else "DENEGAR"
    return "DENEGAR"


def _temporal(ctx, horas, via):
    cumple = ctx.get("aprobado") and ctx.get("horas", 99) <= horas and ctx.get("via") == via
    return "PERMITIR_TEMPORAL" if cumple else "DENEGAR"


def decidir_red(equipo):
    """NAC: a qué red entra un equipo cuando se conecta en una agencia."""
    if equipo.get("tipo") == "cajero":
        conocido = equipo.get("inventariado") and equipo.get("puerto_dedicado")
        return "cajeros_region" if conocido else "sin_red"
    if not equipo.get("certificado"):
        return "sin_red"
    return "red_agencia" if equipo.get("parches") else "remediacion"


class KMS:
    """Cifrado por sobre: la llave maestra no sale; la de datos se guarda cifrada."""

    def __init__(self):
        self._maestra = {"core": AESGCM.generate_key(256)}
        self._autorizados = {"core": {"app_core"}}
        self.registro = []

    def nueva_llave(self, app):
        llave, n = AESGCM.generate_key(256), os.urandom(12)
        return llave, n + AESGCM(self._maestra[app]).encrypt(n, llave, app.encode())

    def abrir_llave(self, app, solicitante, cifrada):
        self.registro.append((solicitante, app))
        if solicitante not in self._autorizados[app]:
            raise PermissionError("sin permiso sobre la llave")
        return AESGCM(self._maestra[app]).decrypt(cifrada[:12], cifrada[12:], app.encode())


def cifrar(llave, texto):
    n = os.urandom(12)
    return n + AESGCM(llave).encrypt(n, texto.encode(), None)


def descifrar(llave, dato):
    return AESGCM(llave).decrypt(dato[:12], dato[12:], None).decode()


def enmascarar(dni):
    return "****" + dni[-4:]


def revisar_salida(texto, etapa):
    """DLP: actúa cuando un archivo que sale lleva más de 50 números de DNI."""
    if len(re.findall(r"\b\d{8}\b", texto)) <= 50:
        return "PERMITIR"
    return {1: "REGISTRAR", 2: "ADVERTIR", 3: "BLOQUEAR"}[etapa]
