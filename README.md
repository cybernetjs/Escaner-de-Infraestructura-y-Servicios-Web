# Scanner de Infraestructura y Servicios Web (MVP)

Proyecto multi-lenguaje orientado a auditorias autorizadas y bug bounty dentro de alcance permitido.

## Uso responsable

- Ejecutar solo contra activos con autorizacion explicita.
- No usar contra sistemas fuera de alcance.
- Este proyecto esta disenado para reconocimiento defensivo.

## Anti-bloqueo basico

- Rotacion de `User-Agent` habilitada en Rust, Go, Node.js/Playwright y Python.
- Cada request HTTP selecciona un User-Agent desde un pool de navegadores comunes.
- Rotacion opcional de proxies con fallback automatico ante HTTP 403/429.
- Es una medida de reduccion de bloqueos triviales, no evade controles avanzados.

Para habilitar proxies, usa un archivo tipo lista como `orchestrator/proxies_example.txt`.

## Arquitectura por lenguaje

- Rust: red, puertos, servicios, banners activos y versionado por fingerprint.
- Go: descubrimiento concurrente de rutas, paneles admin y rutas sensibles.
- Node.js + Playwright: tecnologias web, frameworks, librerias visibles, endpoints/API.
- Python: OSINT de proveedor/hosting, subdominios, CMS y correlacion final.

## Requisitos

- Rust 1.75+
- Go 1.21+
- Node.js 20+
- Python 3.11+

## Instalacion rapida

1. Node:
   - `cd node_analyzer`
   - `npm install`
   - `npx playwright install`
2. Python:
   - `cd python_osint`
   - `pip install -r requirements.txt`

## Ejecucion integral

Desde la raiz del proyecto:

```bash
python orchestrator/run_scan.py --domain ejemplo.com --authorized
```

## Docker (recomendado para cualquier PC)

Este proyecto ya puede ejecutarse con Docker sin instalar Rust/Go/Node/Python en la maquina anfitriona.

1. Construir imagen:

```bash
docker compose build
```

2. Escaneo por dominio:

```bash
docker compose run --rm scanner --domain ejemplo.com --authorized
```

3. Escaneo con tuning:

```bash
docker compose run --rm scanner --domain ejemplo.com --authorized --max-retries 1 --base-delay 0.5 --rate-limit-ms 100 --module-timeout 120
```

4. Modo batch:

```bash
docker compose run --rm scanner --domains-file orchestrator/domains_example.txt --authorized
```

5. Con proxies:

```bash
docker compose run --rm scanner --domain ejemplo.com --authorized --proxies-file orchestrator/proxies_example.txt
```

Los reportes quedan en la carpeta local `output/` porque esta montada como volumen.

Nota: la GUI de Tkinter no esta pensada para correr dentro de este contenedor. Docker aqui esta orientado al flujo CLI/orquestador.

## Interfaz grafica

Puedes usar interfaz grafica para escribir el dominio y ver resultados en la misma app:

```bash
python orchestrator/gui.py
```

En Windows sin consola:

```bash
pythonw orchestrator/gui.pyw
```

En la GUI:

- Escribes el dominio en el campo Dominio.
- Presionas Ejecutar escaneo.
- Ves un dashboard completo con estilo consola (resumen, puertos/servicios, APIs/endpoints, rutas, infraestructura y JSON).
- Tambien puedes abrir `output/final_report.json`, `output/final_report.csv` y `output/final_report.html` desde los botones.

## Comandos de uso rapido

Ejecutar GUI:

```bash
python orchestrator/gui.py
```

Ejecutar por CLI (dominio unico):

```bash
python orchestrator/run_scan.py --domain ejemplo.com --authorized
```

Ejecutar por CLI con tuning:

```bash
python orchestrator/run_scan.py --domain ejemplo.com --authorized --max-retries 1 --base-delay 0.5 --rate-limit-ms 100 --module-timeout 120
```

Con control de estabilidad (reintentos/backoff/rate limit):

```bash
python orchestrator/run_scan.py --domain ejemplo.com --authorized --max-retries 3 --base-delay 1.8 --rate-limit-ms 800 --module-timeout 700
```

Con proxies rotativos (opcional):

```bash
python orchestrator/run_scan.py --domain ejemplo.com --authorized --proxies-file orchestrator/proxies_example.txt
```

Salida principal:

- `output/final_report.json`
- `output/final_report.csv`
- `output/final_report.html`

## Modo batch

Crear un archivo de dominios, por ejemplo `domains.txt`:

```txt
example.com
api.example.com
# comentario
demo.test
```

Tambien tienes un ejemplo listo en `orchestrator/domains_example.txt`.

Ejecutar batch:

```bash
python orchestrator/run_scan.py --domains-file domains.txt --authorized
```

Batch con parametros de resiliencia:

```bash
python orchestrator/run_scan.py --domains-file domains.txt --authorized --max-retries 3 --base-delay 2.0 --rate-limit-ms 1000
```

Batch con proxies:

```bash
python orchestrator/run_scan.py --domains-file domains.txt --authorized --proxies-file orchestrator/proxies_example.txt
```

Salida batch:

- `output/final_report_batch.json`
- `output/final_report.csv`
- `output/final_report.html`

## Modulos individuales

Rust:

```bash
cargo run --manifest-path rust_probe/Cargo.toml -- --domain ejemplo.com --output output/rust_probe.json
```

Incluye:

- Puertos abiertos y servicios estimados.
- Banners de servicio cuando son detectables (HTTP/SMTP/FTP y similares).
- Fingerprints de versiones extraidos de headers y banners.

Go:

```bash
go run go_discovery/main.go -base https://ejemplo.com -wordlist orchestrator/wordlists/common.txt -output output/go_discovery.json
```

Node:

```bash
node node_analyzer/index.js --url https://ejemplo.com --output output/node_analyzer.json --render
```

Python:

```bash
python python_osint/osint.py --domain ejemplo.com --output output/python_osint.json
```

Nota:

- Si faltan dependencias `python-whois` o `ipwhois`, el modulo sigue funcionando con salida parcial y lo reporta en `dependency_status`.

## Seguridad y publicacion

- El escaneo requiere confirmacion explicita con `--authorized`.
- El orquestador sanea logs para no exponer rutas absolutas locales en reportes.
- Los artefactos de `output/` estan ignorados por git (`output/*`) y se conserva solo `output/.gitkeep`.
- Antes de subir a GitHub, revisa que no existan dominios sensibles en archivos temporales locales.

## Verificacion rapida antes de subir

1. Validar scripts Python:

```bash
python -m py_compile orchestrator/run_scan.py orchestrator/gui.py python_osint/osint.py
```

2. Probar escaneo de humo:

```bash
python orchestrator/run_scan.py --domain example.com --authorized --max-retries 0 --base-delay 0.5 --rate-limit-ms 100 --module-timeout 120
```

3. Limpiar artefactos generados (recomendado antes de commit, PowerShell):

```powershell
if (Test-Path "rust_probe/target") { Remove-Item -Recurse -Force "rust_probe/target" }
if (Test-Path "node_analyzer/node_modules") { Remove-Item -Recurse -Force "node_analyzer/node_modules" }
if (Test-Path "python_osint/.venv") { Remove-Item -Recurse -Force "python_osint/.venv" }
Get-ChildItem -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem "output" -File | Where-Object { $_.Name -ne ".gitkeep" } | Remove-Item -Force
```

## Subir a GitHub

Si todavia no tienes repo git inicializado en esta carpeta:

```bash
git init
git add .
git commit -m "feat: scanner multi-lenguaje con GUI y orquestador"
git branch -M main
git remote add origin https://github.com/TU_USUARIO/TU_REPO.git
git push -u origin main
```
