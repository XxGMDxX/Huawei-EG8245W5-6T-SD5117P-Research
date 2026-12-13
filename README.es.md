# Investigación Huawei EG8245W5-6T / SD5117P

Herramientas offline y reproducibles para analizar UBI, SquashFS, componentes
ARM de arranque y evidencia NAND preservada.

Este árbol público contiene código, pruebas y metodología. No contiene volcados
NAND, firmware Huawei extraído, datos privados ni proyectos Ghidra. Los
resultados se clasifican como CONFIRMADO, PARCIAL, HIPÓTESIS o BLOQUEADO.

Consulta [README.md](README.md) y la documentación bilingüe en `docs/`.

## Pruebas

```powershell
py -3 -m unittest discover -s tests -p "test_*.py" -q
```

Las herramientas reciben rutas locales de evidencia y no escriben NAND,
flashean dispositivos ni ejecutan firmware extraído.
