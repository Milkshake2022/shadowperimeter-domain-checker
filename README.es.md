# Shadow Perimeter Domain Checker

[English](README.md) · [Shadow Perimeter](https://shadowperimeter.com/)

Revisa la configuración pública de correo de un dominio y genera un informe que puedas compartir con tu proveedor. Comprueba SPF, DMARC y MX. También puedes verificar el certificado TLS.

## Prueba sin conexión en Windows

Necesitas Python 3.10 o posterior. Abre PowerShell en la carpeta del proyecto. En Linux o macOS puedes sustituir `py` por `python3`.

```powershell
py checker.py --demo --lang es
py checker.py --demo --lang es --json ejemplo.json
py -m unittest -v
```

El ejemplo usa datos ficticios. Muestra dos registros SPF en conflicto, una política DMARC de monitoreo y un MX nulo. No requiere claves ni conexión.

## Revisar un dominio autorizado

Sustituye example.org por tu dominio. Elige nombres nuevos para los informes.

```powershell
py checker.py example.org --lang es --json resultado.json
py checker.py example.org --lang es --tls
```

Para generar PDF instala la dependencia opcional en tu entorno de Python.

```powershell
py -m pip install -r requirements-pdf.txt
py checker.py --demo --lang es --pdf ejemplo.pdf
```

## Interpretación

- **Observado** indica que se encontró un registro o certificado. Verifica que coincida con tu configuración prevista.
- **Revisar** señala algo que merece investigación. Por ejemplo, dos registros SPF pueden requerir consolidación.
- **Información** identifica decisiones que pueden ser intencionales, como monitorear DMARC.
- **Sin confirmar** indica que falló la consulta. Repite la prueba antes de cambiar registros.

El código de salida 0 significa que hubo resultados para todas las consultas, incluso si hay advertencias. El 1 indica consultas incompletas y el 2 errores de uso o escritura.

## Privacidad y límites

Las consultas reales envían el dominio y el nombre DMARC a Google Public DNS mediante HTTPS. La opción TLS conecta directamente al puerto 443, verifica el certificado y avisa si vence en 30 días o menos. Los informes quedan en tu equipo. Revísalos antes de compartirlos.

La herramienta no modifica registros. No evalúa la herencia DMARC, las inclusiones y límites de SPF, DKIM, la entrega de correo ni toda la configuración TLS. Antes de cambiar una política confirma los remitentes legítimos y su alineación con el dominio.

Se aceptan contribuciones con ejemplos ficticios y pruebas reproducibles. Licencia MIT.
