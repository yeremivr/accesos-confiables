"""Ejecuta los 46 casos y muestra qué decidió cada política."""
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import casos
import politicas as p


def probar_red(version):
    for nombre, origen, destino, servicio, debe_pasar in casos.RED:
        accion, regla = p.evaluar_firewall(origen, destino, servicio, version)
        paso = accion != "DENEGAR"
        yield nombre, "pasa" if debe_pasar else "se bloquea", "pasa" if paso else "se bloquea", f"regla {regla}"


def probar_identidad():
    for nombre, sujeto, recurso, contexto, esperado in casos.IDENTIDAD:
        yield nombre, esperado, p.decidir_acceso(sujeto, recurso, contexto), ""


def probar_equipos():
    for nombre, equipo, esperado in casos.EQUIPOS:
        yield nombre, esperado, p.decidir_red(equipo), ""


def probar_datos():
    kms = p.KMS()
    llave, llave_cifrada = kms.nueva_llave("core")
    guardado = p.cifrar(llave, casos.DNI)

    try:
        obtenido = p.descifrar(AESGCM.generate_key(256), guardado)
    except InvalidTag:
        obtenido = "ilegible"
    yield "Copia robada de la base, sin acceso al KMS", "ilegible", obtenido, ""

    try:
        kms.abrir_llave("core", "dba", llave_cifrada)
        obtenido = "abierta"
    except PermissionError:
        obtenido = "denegado y registrado" if ("dba", "core") in kms.registro else "denegado"
    yield "El administrador de la base pide la llave", "denegado y registrado", obtenido, ""

    leido = p.descifrar(kms.abrir_llave("core", "app_core", llave_cifrada), guardado)
    yield "La aplicación del core lee el DNI", casos.DNI, leido, ""
    yield "La pantalla de agencia muestra el DNI", "****1236", p.enmascarar(leido), ""

    for nombre, texto, etapa, esperado in casos.SALIDA:
        yield nombre, esperado, p.revisar_salida(texto, etapa), ""


def todos(version="v3"):
    return {
        "Red": list(probar_red(version)),
        "Identidad": list(probar_identidad()),
        "Equipos": list(probar_equipos()),
        "Datos": list(probar_datos()),
    }


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    version = sys.argv[1] if len(sys.argv) > 1 else "v3"
    if version not in p.REGLAS:
        sys.exit("Versiones disponibles: v2, v3")
    total = correctos = 0
    for grupo, filas in todos(version).items():
        print(f"\n{grupo}")
        for nombre, esperado, obtenido, detalle in filas:
            bien = esperado == obtenido
            total, correctos = total + 1, correctos + bien
            print(f"  {'bien ' if bien else 'FALLA'}  {nombre:<56} {obtenido} {detalle}")
    print(f"\nReglas {version}: {correctos} de {total} casos correctos")
    return 0 if correctos == total else 1


if __name__ == "__main__":
    sys.exit(main())
