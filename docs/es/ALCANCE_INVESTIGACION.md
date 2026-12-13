# Alcance de la investigación pública

El árbol privado contiene evidencia NAND preservada, bases Ghidra y auditorías
por fase. Esos fixtures se excluyen intencionalmente. Las pruebas públicas usan
entradas sintéticas o parsers autónomos; los análisis que requieren un dump
privado permanecen en el informe maestro privado y no se presentan como
ejecutables desde este repositorio por sí solos.

El proyecto realiza análisis estático/offline. No demuestra que un bootloader se
ejecute, que el rootfs esté íntegro ni que el equipo pueda arrancar Linux
personalizado.
