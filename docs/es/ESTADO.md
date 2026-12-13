# Estado público de la investigación

## Confirmado

- Geometría de trabajo SPI-NAND: MAIN 2048 bytes y OOB 128 bytes.
- Reconstrucción UBI con EC/VID, CRC de cabeceras, volumen, LEB y PEB.
- Rootfs identificado como SquashFS 4.0 con LZMA.
- Kernel identificado como Linux ARM 4.4.219 dentro de un contenedor uImage.
- Candidatos U-Boot A/B con framing `whwh`, etiqueta, longitud y límites observables.
- Herramientas de comparación y pruebas offline.

## Parcial

- Interpretación de algunas rutas U-Boot y selección A/B.
- Identificación de funciones ARM alrededor del acceso por bloques.
- Integridad de regiones que tienen discrepancias entre adquisiciones.

## Bloqueado

- Directorio raíz SquashFS completo.
- Tabla de fragmentos y fragmento 445.
- Data CRC del kernel.
- Device Tree completo validado.
- Ejecución real del bootloader.

La evidencia privada que respalda estos estados no forma parte de este repositorio.
