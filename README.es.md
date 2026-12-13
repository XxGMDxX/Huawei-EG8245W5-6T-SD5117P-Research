# Investigación Huawei EG8245W5-6T / SD5117P

Este repositorio contiene la parte pública y offline de una investigación de
hardware e ingeniería inversa del Huawei EchoLife EG8245W5-6T, placa HG8245WK
VER A. El estudio cubre la plataforma ARMv7 sospechada HiSilicon SD5117P, la
memoria SPI-NAND, los volúmenes UBI, los metadatos SquashFS, los componentes de
arranque Linux y la relación entre un candidato U-Boot y Linux.

La evidencia de trabajo identificó páginas MAIN de 2048 bytes, OOB de 128 bytes,
PEB de 131072 bytes y dos áreas lógicas de firmware llamadas habitualmente
`allsystemA` y `allsystemB`. El rootfs se identifica como SquashFS 4.0 con
LZMA. También se identificó un kernel Linux 4.4.219 dentro de un contenedor
uImage; su cabecera es reconocible, pero la integridad del payload sigue sin
resolverse.

El análisis estático encontró candidatos U-Boot en ambas áreas. Cada uno tiene
un registro observado `whwh`, una etiqueta de versión, una cabecera de 0x54
bytes y un payload ARM acotado de 487340 bytes. Las copias A/B son fuertemente
homólogas. Se estudiaron llamadas ARM, cadenas UBI y construcción de bootargs
con parsers independientes, Capstone y Ghidra. Las referencias estáticas no se
presentan como prueba de que el equipo haya ejecutado esas rutas.

Los bloqueos principales son el directorio raíz SquashFS, un puntero inválido
de la tabla de fragmentos, los archivos dependientes del fragmento 445, el CRC
del payload del kernel y la falta de un Device Tree completo validado. Estos
límites forman parte del resultado: el proyecto no afirma haber recuperado un
firmware íntegro ni haber demostrado el arranque de Linux personalizado.

## Método y seguridad

El flujo conserva adquisiciones originales, registra SHA-256 y procedencia
física, valida cabeceras EC/VID de UBI, reconstruye volúmenes lógicos y separa
bytes observados de estructuras inferidas. Los estados son CONFIRMADO, PARCIAL,
HIPÓTESIS y BLOQUEADO. El árbol público contiene parsers, pruebas y metodología;
los dumps, firmware extraído, datos privados y bases Ghidra quedan excluidos.

Las herramientas son offline. No escriben NAND, no flashean hardware, no
alteran ECC/B0 ni ejecutan firmware extraído.

## Pruebas

```powershell
py -3 -m unittest discover -s tests -p "test_*.py" -q
```

Consulta [README.md](README.md), `docs/` y [LICENSE_STATUS.md](LICENSE_STATUS.md).

## Recorrido paso a paso

### 1. Preservar la adquisición

El primer paso consiste en conservar MAIN y OOB sin editar, calcular SHA-256 y
registrar geometría, página, PEB, estado ECC y herramienta de lectura. Las
copias de trabajo se crean fuera de los archivos originales. Una lectura
repetida se compara byte a byte, pero la coincidencia no se interpreta como
certificación absoluta de integridad.

### 2. Convertir la geometría física

Cada página MAIN de 2048 bytes y su OOB de 128 bytes se relacionan con una
página física NAND. Sesenta y cuatro páginas forman un PEB de 131072 bytes.
Los scripts conservan la diferencia entre offset físico, PEB, LEB, volumen y
offset dentro de una imagen reconstruida. Esta separación evita confundir un
offset de rootfs con una dirección NAND.

### 3. Reconstruir UBI

Se escanean las cabeceras EC y VID. Primero se comprueban magic y CRC; después
se agrupan los candidatos por `vol_id` y `lnum`. El selector compara `sqnum`,
`copy_flag`, tamaño y CRC de datos cuando están disponibles, documentando por
qué se eligió cada PEB. Las áreas incompletas permanecen incompletas: no se
rellenan LEB ausentes con ceros ni con bytes de otra imagen.

### 4. Localizar componentes Linux

Sobre copias de los volúmenes se comprueban superblocks, contenedores uImage,
kernel, rootfs y límites declarados. Cada componente se extrae con offset,
tamaño, hash y procedencia. Binwalk, Unblob y ubi-reader se usan como contraste;
una firma aislada nunca basta para declarar una extracción válida.

### 5. Recorrer SquashFS

Se valida el superblock y se distinguen tablas de inodos, directorios,
fragmentos, IDs y XAttrs. Las cabeceras de metadata de dos bytes se interpretan
por bloque: longitud, indicador de compresión, límites y salida LZMA. No se
concatenan streams independientes ni se usan offsets descomprimidos como si
fueran offsets físicos.

### 6. Validar estructuras recuperadas

Un bloque solo se considera recuperado cuando el stream termina, el tamaño de
salida coincide y las estructuras internas son válidas. Los controles positivos
incluyen salidas de metadata de 428, 8192, 4288 y 912 bytes. El directorio raíz
continúa bloqueado porque su stream de 1463 bytes no produce una salida completa
de 2668 bytes. El índice de fragmentos apunta fuera de `bytes_used`, por lo que
el fragmento 445 no se inventa.

### 7. Analizar el bootloader

El candidato U-Boot se analiza como ARM32 little-endian con Capstone y Ghidra,
sin ejecutarlo. Se registran funciones, referencias CALL frente a referencias
DATA, literales, bootargs, cadenas UBI y mensajes A/B. Las etiquetas y nombres
de cadenas se conservan como pistas, no como prueba de flujo ejecutado.

### 8. Comparar las áreas A/B

Se buscan candidatos homólogos sin asumir sus offsets. En este caso ambos tienen
un registro `whwh` y payload ARM de 487340 bytes. La región problemática de ARM
coincide, mientras existen diferencias en otros bytes. Esa comparación ayuda a
descartar una explicación simple por selección A/B, pero no sustituye una fuente
físicamente independiente.

### 9. Clasificar el resultado

Cada hallazgo termina en una de cuatro categorías:

- **CONFIRMADO:** respaldado directamente por bytes y validación estructural.
- **PARCIAL:** hay evidencia fuerte, pero falta una condición de validación.
- **HIPÓTESIS:** explicación plausible que requiere una prueba nueva.
- **BLOQUEADO:** los datos disponibles no permiten resolverlo sin inventar bytes.

## Herramientas propias

Los parsers UBI v2, validadores EC/VID, comparadores RAW, recorridos SquashFS,
auditorías ARM y pruebas están en `scripts/` y `tests/`. Los scripts que
requieren evidencia privada aceptan rutas del operador en el árbol de trabajo;
los fixtures no se distribuyen en este repositorio.
