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
