# Hallazgos técnicos consolidados

## Plataforma y evidencia

El objetivo es un Huawei EchoLife EG8245W5-6T con placa HG8245WK VER A y un
SoC identificado como HiSilicon SD5117P. La arquitectura ARMv7 little-endian
se apoya en el código candidato y en las imágenes Linux observadas; la
identificación exacta del núcleo Cortex-A9 y algunos periféricos siguen siendo
inferencias hasta disponer de documentación primaria o una tabla de hardware
válida.

La memoria observada es una SPI-NAND XTX XT26G01C probable, con ID de trabajo
`00 0B 11`, páginas MAIN de 2048 bytes y OOB de 128 bytes. El PEB de trabajo es
131072 bytes y contiene 64 páginas MAIN. Las adquisiciones originales conservan
MAIN y OOB por separado; el lector PNDR también registra el estado ECC.

## UBI

La reconstrucción separa el offset físico del PEB, el LEB lógico, el volumen y
la procedencia de cada bloque. Las cabeceras EC y VID se validan por magic y
CRC antes de usar un PEB. El selector v2 considera volumen, LEB, `sqnum`,
`copy_flag`, tamaño y CRC de datos cuando están disponibles.

Se reconstruyeron 364 LEB del área A. El área B tiene 362 de 364 LEB
identificados; los LEB 91 y 157 permanecen ausentes y no se rellenan. Las
selecciones de UBI v2 coincidieron con la implementación anterior en los
bloques relevantes. Esta coincidencia valida la selección lógica, no la
integridad física de todos los bytes.

## SquashFS y Linux

El rootfs presenta un superblock SquashFS 4.0 con LZMA, 6680 inodos declarados
y 446 fragmentos. Cuatro bloques de metadatos se descomprimen correctamente y
se usan como controles positivos. El inodo raíz tiene una relación estructural
importante: `file_size - 3 = 274`, y `offset 2394 + 274 = 2668`, que coincide
con la salida declarada para el bloque de directorio raíz.

El bloque de directorio raíz comienza en el offset de rootfs `0x2601026`, en
la página física 19506 y columna 186. Sus 1463 bytes no producen una salida
LZMA completa con los decodificadores probados. RAW y PNDR difieren en un bit
dentro del stream, pero ninguna variante ha permitido declarar el directorio
recuperado.

El puntero de fragment index observado es `0xC2C5A987F43F4A3D`, fuera de
`bytes_used`. Es idéntico en las fuentes comparadas y por eso no se atribuye a
una selección A/B. El fragmento 445 y los cuatro archivos que dependen de él
siguen bloqueados.

## Adquisiciones y ECC

PNDR mostró MAIN estable dentro de las pruebas de control y OOB estable durante
lecturas repetidas de una misma caché. Entre cargas PAGE READ independientes
variaron 52 bytes OOB, exactamente la región documentada como paridad ECC para
la variante estudiada. C0 `0xF0` se conserva como estado de posible error ECC
no corregible; no se interpreta como una certificación de datos correctos.

El CRC del transporte PNDR solo protege el mensaje USB. No equivale al ECC de
la NAND ni al CRC de un kernel, UBI o uImage. La comparación RAW1/RAW2 y PNDR
se mantiene byte a byte, sin corrección por mayoría.

## U-Boot y arranque

Los volúmenes A y B contienen un registro con magic `whwh`, etiqueta de versión,
cabecera observada de 0x54 bytes y un payload ARM de 487340 bytes. Ambas áreas
son homólogas y las diferencias no resuelven la región ARM problemática.

El candidato contiene cadenas U-Boot 2020.01, referencias estáticas a UBI,
mensajes de selección A/B, consola `ttyAMA1` y construcción de bootargs. Estos
datos prueban la presencia de código y literales relacionados, pero no prueban
que el equipo ejecutara esta copia ni que una cadena encontrada sea una llamada.

La región alrededor de `0x81F1DBBC` tiene cinco llamadas ARM directas desde
sitios comprobados. Ghidra detiene la función en bytes no decodificables y
Capstone encuentra código ARM antes y después, pero no hay continuidad
demostrada entre el prólogo `0x81F1DBA0` y `0x81F1DBCC`. No se parchearon bytes
ni se ejecutó el candidato.

## Estado de recuperación

| Componente | Estado | Motivo |
|---|---|---|
| Cabeceras UBI EC/VID | CONFIRMADO | Magic, geometría y CRC en muestras válidas |
| Mapa UBI A | CONFIRMADO | 364 LEB reconstruidos |
| Mapa UBI B | PARCIAL | Faltan LEB 91 y 157 |
| SquashFS superblock | CONFIRMADO | Formato y parámetros reconocibles |
| Bloques metadata de control | CONFIRMADO | Descompresión estructural válida |
| Directorio raíz | BLOQUEADO | Stream LZMA no recuperado completamente |
| Fragment table/445 | BLOQUEADO | Índice fuera de límites |
| Kernel header | CONFIRMADO | Cabecera uImage reconocible |
| Kernel payload CRC | BLOQUEADO | CRC de datos no coincide |
| Device Tree completo | BLOQUEADO | Candidatos no validan FDT completo |
| U-Boot candidato | PARCIAL | Código ARM y framing observados; ejecución no probada |

## Reproducibilidad

Los parsers aceptan rutas de trabajo suministradas por el operador y deben
ejecutarse sobre copias. Para reproducir resultados con evidencia privada se
necesitan los fixtures locales que deliberadamente no se publican: dumps MAIN y
OOB, mapas PEB/LEB, volúmenes reconstruidos y exportaciones Ghidra. Los tests
publicados usan controles sintéticos o no requieren esos archivos.
