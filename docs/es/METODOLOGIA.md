# Metodología

El proyecto separa cinco capas:

1. **Evidencia:** adquisiciones MAIN/OOB, hashes, procedencia física y estado ECC.
2. **Reconstrucción:** conversión página–PEB–LEB y selección UBI.
3. **Filesystem:** superblock, metadatos SquashFS, LZMA, inodos, directorios y fragmentos.
4. **Arranque:** uImage, U-Boot candidato, ARM, bootargs y Device Tree.
5. **Validación:** comparación de adquisiciones, CRC, SHA-256, pruebas y procedencia.

Cada conclusión debe indicar si está confirmada por bytes, respaldada por una
estructura, inferida por análisis estático o bloqueada por datos faltantes.
Una coincidencia entre adquisiciones no demuestra por sí sola integridad física.

## Flujo reproducible

```text
adquisición preservada → hash y geometría → UBI EC/VID → volumen lógico
→ superblock SquashFS → bloques de metadatos → validación estructural
```

Los scripts trabajan sobre copias indicadas por el operador. No escriben NAND
ni ejecutan binarios extraídos.
