# El error que no se veía en el papel

**Confianza digital** · [Pagos](https://github.com/yeremivr/pagos-confiables) · **Accesos** · [Cifrado](https://github.com/yeremivr/cifrado-confiable)

Diseñamos la seguridad de un banco ficticio, la revisamos varias veces y parecía correcta. Después convertimos sus políticas en código, las pusimos a prueba y apareció un camino abierto desde la zona expuesta a Internet hasta el directorio que guarda las cuentas del personal.

La causa cabía en una palabra. Una regla permitía iniciar sesión a los «servidores», y el servidor web, el más expuesto de todos, también era un servidor.

## Qué hace este proyecto

Toma las reglas del banco y las somete a 46 situaciones, unas legítimas y otras no. Cada una tiene una respuesta esperada. Si el resultado es distinto, el diseño tiene un error.

| Qué se prueba | Casos | Un ejemplo |
|---|:--:|---|
| Red | 21 | La API comprometida intenta llegar al directorio |
| Identidad | 13 | Alguien con la clave y el SMS robados transfiere desde otro celular |
| Equipos | 4 | Una laptop desconocida se conecta en una agencia |
| Datos | 8 | Se roban la base de datos, pero no la llave |

## Lo que aprendimos

**Bloquear de más también es una falla.** Nuestro primer borrador solo acertó 12 de los 21 casos de red. No dejaba entrar a los atacantes, pero tampoco permitía que las agencias iniciaran sesión.

**Una regla correcta puede apoyarse en un grupo equivocado.** La segunda versión llegó a 20 de 21. El caso que faltaba era el camino hacia el directorio.

**Robar la clave no debería bastar.** En la versión final, quien tiene la contraseña y el SMS de un cliente sigue sin poder transferir, porque también necesita su celular vinculado.

## Compruébalo

```bash
pip install -r requirements.txt
python simulador.py v2
python simulador.py v3
```

La versión 2 muestra el error. La versión 3 lo corrige y cumple los 46 casos.

| Archivo | Contenido |
|---|---|
| `politicas.py` | Las reglas de red, acceso, equipos, cifrado y salida de datos |
| `casos.py` | Las situaciones y la respuesta esperada de cada una |
| `simulador.py` | Ejecuta los casos y muestra qué regla decidió |
| `test_politicas.py` | Las mismas comprobaciones, como pruebas automáticas |

## Límites

El banco no existe y todos los datos son inventados. La simulación comprueba que las políticas sean coherentes entre sí; no demuestra que un firewall real las aplique bien.

Esta versión se reconstruyó a partir del informe original. Las reglas de red finales y los 46 casos provienen de ahí; el control de equipos y parte del programa se volvieron a escribir. El primer borrador se cita del informe y no está incluido.

## Queda una pregunta abierta

Al final, quien roba la base de datos se lleva un archivo que no puede leer. Hoy. ¿Y dentro de diez años?

La respuesta está en **[Cifrado confiable](https://github.com/yeremivr/cifrado-confiable)**, y puedes comprobarla con un secreto inventado por ti.

## El trabajo completo

El [informe completo](docs/informe.pdf) desarrolla la arquitectura, los riesgos y los controles, y presenta a sus autores.

UPC, 2026. El código se reconstruyó con apoyo de un asistente de IA.
