# AERO macOS — Analizador APFS, Limpiador Seguro, Telemetría y Antivirus

**AERO** es una aplicación de escritorio moderna para **macOS** construida en Python con **CustomTkinter**, diseñada para analizar y limpiar de forma segura el almacenamiento de **«Datos del Sistema» (System Data)** en volúmenes APFS, monitorizar **RAM / CPU / GPU** en tiempo real y auditar la seguridad del equipo en Mac (Apple Silicon M1/M2/M3/M4 e Intel).

---

## ✨ Características Principales

1. **Cálculo Físico Real en APFS (`st_blocks * 512`) y Escaneo Multihilo**:
   - Calcula los bloques físicos reales ocupados en el SSD APFS (evitando tamaños lógicos inflados en *sparse files* como `Docker.raw`), deduplica enlaces duros por `(st_dev, st_ino)` y paraleliza la medición con `ThreadPoolExecutor` y cancelación instantánea (**«⏹ Detener Escaneo»**).
   - Barra de capacidad del contenedor APFS en tiempo real y detección guiada de permisos **TCC (Acceso Total al Disco)**.

2. **7 Módulos Especializados**:
   - **🧹 1. Cachés y Registros Seguros**: Analiza `~/Library/Caches` (incluyendo navegadores Chrome, Brave, Firefox, Edge, Arc y Spotify), `~/Library/Logs`, cachés internas de cualquier aplicación **Electron / Chromium** (`Cache`, `Code Cache`, `CachedData`, `GPUCache`, `GraphiteDawnCache`) y temporales Darwin en `/private/var/folders`, protegiendo siempre carpetas críticas de Apple (`CloudKit`, `PassKit`, `FamilyCircle`).
   - **💻 2. Desarrollo, IA y Contenedores**: Escanea `~/.cache`, `Xcode DerivedData`, `Archives`, `iOS DeviceSupport`, `CoreSimulator`, backups locales iOS (`MobileSync/Backup`), `Docker.raw`, `HuggingFace`, `uv`, `npm`, `npx`, `Yarn`, `pnpm`, `Bun`, `TypeScript`, `Playwright`, `PyInstaller`, `pip`, `Conda`, `Go`, `Gradle`, `Flutter/Dart`, `Maven`, `Cargo`, `CocoaPods`, `Homebrew` y entornos inactivos (`node_modules`, `.venv`, `.next`, `target`) en carpetas de proyectos configurables.
   - **📦 3. Inspector Inteligente de Restos de Apps**: Cruza `~/Library/Application Support`, `~/Library/Containers` y carpetas ocultas de `~` con `/Applications`, `~/Applications`, Spotlight (`mdfind`) y binarios CLI en `PATH`. Solo preselecciona aplicaciones **confirmadas como desinstaladas** y marca las carpetas no verificadas como **«🟡 Revisar»** para evitar falsos positivos.
   - **📥 4. Descargas Pesadas y Time Machine**: Localiza archivos `> 500 MB` en `~/Downloads` y permite detectar y **purgar instantáneas locales** de Time Machine (`tmutil`) en 1 clic.
   - **⚡ 5. Arranque y Optimización (Boot & Login Profiler)**:
     - Cronómetro de arranque en 3 fases (`Kernel ➔ LoginWindow`, `Contraseña ➔ Escritorio` y tiempo activo).
     - Auditoría inteligente adaptada a **Apple Silicon** (reconociendo el cifrado hardware de FileVault en Secure Enclave), sobrecarga del Escritorio, reapertura `TALLogoutSavesState`, extensiones `pluginkit`, demonios `launchctl` y Spotlight.
     - **Copia de seguridad reversible**: todos los ajustes de `defaults` y servicios deshabilitados pueden restaurarse en 1 clic con **«↩️ Revertir Ajustes»**.
   - **🚀 6. Monitor RAM, CPU y GPU (Telemetría en Vivo con Sparklines)**:
     - Panel Bento de 3 columnas con **auto-refresco en vivo (cada 3s)** y **gráficas históricas sparkline** para Memoria Unificada/Swap, Carga de CPU y Uso de GPU Metal (`IOAccelerator`).
     - Agrupador de procesos y botón **«🚀 Activar Modo Turbo RAM»** para reciclar demonios en segundo plano sin cerrar tus apps de trabajo.
   - **🛡️ 7. Escáner Antivirus y Blindaje macOS**:
     - Integración en espacio de usuario con **ClamAV** (`clamscan` + `freshclam` sin `sudo` para firmas) combinada con **Auditoría nativa de persistencia macOS** (`LaunchAgents`, `LaunchDaemons`, firmas `codesign` y ejecutables ocultos en zonas de riesgo).
     - Panel de postura de seguridad nativa: **SIP (`csrutil`)**, **Gatekeeper (`spctl`)**, **XProtect** y **FileVault**, con gestión de rutas confiables.

3. **Control Total, Búsqueda e Historial Auditable**:
   - Buscador instantáneo por nombre/ruta/categoría, filtro por nivel de seguridad (`Todos` / `Seguros` / `Revisar`), ordenación por **Mayor tamaño** o **Más antiguos** y paginación dinámica.
   - Todo borrado utiliza exclusivamente **`Send2Trash`** hacia la Papelera del Mac, con lista blanca global (**«Ignorar»**) e historial acumulado en `~/Library/Application Support/AERO/`.

---

## 🚀 Ejecución desde Código Fuente

```bash
# 1. Clonar el repositorio
git clone https://github.com/dga80/AERO.git
cd AERO

# 2. Crear entorno virtual e instalar dependencias
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Ejecutar la aplicación
python3 main.py
```

---

## 🧪 Ejecutar Batería de Tests

```bash
source .venv/bin/activate
pytest -v
```

---

## 📦 Crear el Ejecutable Nativo (`AERO.app`)

El proyecto incluye icono Retina nativo (`assets/AERO.icns`), `AERO.spec` con metadatos `Info.plist` y script automatizado con **PyInstaller**:

```bash
chmod +x build_app.sh
./build_app.sh
open dist/AERO.app
```
