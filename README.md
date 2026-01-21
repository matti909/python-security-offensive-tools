# Security Tools

Herramientas CLI de seguridad escritas en Python con Typer y Rich.

## Herramientas

### iplocation.py
Geolocalización de direcciones IP y hostnames.

```bash
python iplocation.py -h google.com
```

### webpen.py
Herramienta para pentesting de aplicaciones web.

```bash
# Información del objetivo
python webpen.py info https://example.com

# Escaneo de directorios
python webpen.py dirscan https://example.com

# Escaneo de vulnerabilidades básicas
python webpen.py vulnscan https://example.com
```

## Instalación

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Requisitos

- Python 3.10+
- Dependencias en `requirements.txt`

## Uso ético

Estas herramientas son para fines educativos y auditorías de seguridad autorizadas. Usar solo en sistemas propios o con permiso explícito del propietario.
