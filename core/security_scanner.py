"""Antivirus & macOS Threat Scanner for AERO.

Combines:
1. ClamAV (clamscan + freshclam) with a user-space signature database in
   ~/Library/Application Support/AERO/clamav/ (no sudo required).
2. Native macOS persistence & heuristic audit (LaunchAgents/Daemons,
   suspicious inline scripts, hidden executables, and unsigned payloads).
3. Native macOS Security Posture Audit (SIP, Gatekeeper, XProtect, FileVault).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

from send2trash import send2trash
from core.utils import get_aero_data_dir, record_cleaning_event


ProgressCallback = Callable[[str, float], None]

SYSTEM_DB_CANDIDATES = [
    Path("/opt/homebrew/var/lib/clamav"),
    Path("/usr/local/var/lib/clamav"),
    Path("/var/lib/clamav"),
]

BINARY_SEARCH_PATHS = [
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/bin",
]

SUSPICIOUS_CMD_TOKENS = (
    "curl ",
    "wget ",
    "base64",
    "osascript",
    "eval ",
    "sh -c",
    "bash -c",
    "zsh -c",
    "python -c",
    "python3 -c",
    "/tmp/",
    "/var/tmp/",
    "/private/tmp/",
)

RISKY_SCRIPT_EXTENSIONS = {".command", ".sh", ".scpt", ".applescript"}


def _clamav_dir() -> Path:
    d = get_aero_data_dir() / "clamav"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _user_db_dir() -> Path:
    d = _clamav_dir() / "db"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _ignored_paths_file() -> Path:
    return _clamav_dir() / "ignored_paths.json"


@dataclass
class MacSecurityPosture:
    sip_enabled: bool
    gatekeeper_enabled: bool
    filevault_enabled: bool
    xprotect_version: str


@dataclass
class SecurityEngineStatus:
    clamav_installed: bool
    clamscan_path: Optional[str]
    freshclam_path: Optional[str]
    brew_path: Optional[str]
    db_dir: str
    db_ready: bool
    db_last_updated: Optional[str]
    db_files_count: int
    db_total_size_bytes: int
    posture: Optional[MacSecurityPosture] = None


@dataclass
class ThreatFinding:
    id: str
    name: str
    path: str
    threat_name: str
    severity: str  # "critical" | "warning"
    source: str    # "ClamAV" | "Auditoría macOS"
    detail: str
    publisher: str = "Sin firma digital"
    recommendation: str = "review"  # "delete" | "disable" | "review"
    recommendation_badge: str = "🟡 REVISAR"
    recommendation_reason: str = ""
    can_trash: bool = True
    trashed: bool = False


@dataclass
class SecurityScanReport:
    mode: str
    started_at: str
    duration_sec: float
    files_scanned: int
    findings: list[ThreatFinding] = field(default_factory=list)
    cancelled: bool = False
    error_message: Optional[str] = None


def _find_binary(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    for directory in BINARY_SEARCH_PATHS:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _ensure_user_freshclam_config() -> Path:
    db_dir = _user_db_dir()
    conf_path = _clamav_dir() / "freshclam.conf"
    conf_text = (
        f"DatabaseDirectory {db_dir}\n"
        "DatabaseMirror database.clamav.net\n"
        "DNSDatabaseInfo current.cvd.clamav.net\n"
        "ConnectTimeout 30\n"
        "ReceiveTimeout 60\n"
        "CompressLocalDatabase yes\n"
    )
    conf_path.write_text(conf_text, encoding="utf-8")
    return conf_path


def _resolve_active_db_dir() -> tuple[Path, list[Path]]:
    """Return the active ClamAV database directory and its signature files."""
    user_db = _user_db_dir()
    candidates = [user_db, *SYSTEM_DB_CANDIDATES]
    for candidate in candidates:
        if not candidate.is_dir():
            continue
        db_files = [
            p for p in candidate.iterdir()
            if p.is_file() and p.suffix.lower() in {".cvd", ".cld", ".cud"}
        ]
        if db_files:
            return candidate, db_files
    return user_db, []


def get_macos_security_posture() -> MacSecurityPosture:
    """Checks native macOS protections: SIP (csrutil), Gatekeeper (spctl), XProtect, and FileVault."""
    sip_on = True
    try:
        out = subprocess.check_output(["csrutil", "status"], text=True, stderr=subprocess.STDOUT, timeout=2)
        sip_on = "enabled" in out.lower()
    except Exception:
        pass

    gk_on = True
    try:
        proc = subprocess.run(
            ["spctl", "--status"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        combined = ((proc.stdout or "") + " " + (proc.stderr or "")).lower()
        if "disabled" in combined:
            gk_on = False
    except Exception:
        pass

    fv_on = False
    try:
        fv_out = subprocess.check_output(["fdesetup", "status"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        fv_on = "FileVault is On" in fv_out
    except Exception:
        pass

    xprotect_ver = "Activo"
    xp_candidates = [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    ]
    for xp_plist in xp_candidates:
        if os.path.isfile(xp_plist):
            try:
                with open(xp_plist, "rb") as fh:
                    pdata = plistlib.load(fh)
                ver = pdata.get("CFBundleShortVersionString")
                if ver:
                    xprotect_ver = f"v{ver}"
                    break
            except Exception:
                continue

    return MacSecurityPosture(
        sip_enabled=sip_on,
        gatekeeper_enabled=gk_on,
        filevault_enabled=fv_on,
        xprotect_version=xprotect_ver,
    )


def get_engine_status() -> SecurityEngineStatus:
    """Inspect ClamAV binaries, Homebrew availability, signature DB status, and macOS posture."""
    clamscan_path = _find_binary("clamscan")
    freshclam_path = _find_binary("freshclam")
    brew_path = _find_binary("brew")
    db_dir, db_files = _resolve_active_db_dir()

    db_ready = len(db_files) > 0
    total_size = sum(p.stat().st_size for p in db_files if p.exists())
    last_updated: Optional[str] = None
    if db_files:
        newest_mtime = max(p.stat().st_mtime for p in db_files if p.exists())
        last_updated = datetime.fromtimestamp(newest_mtime).strftime("%d/%m/%Y %H:%M")

    return SecurityEngineStatus(
        clamav_installed=bool(clamscan_path and freshclam_path),
        clamscan_path=clamscan_path,
        freshclam_path=freshclam_path,
        brew_path=brew_path,
        db_dir=str(db_dir),
        db_ready=db_ready,
        db_last_updated=last_updated,
        db_files_count=len(db_files),
        db_total_size_bytes=total_size,
        posture=get_macos_security_posture(),
    )


def update_virus_database(
    progress_cb: Optional[ProgressCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[bool, str]:
    """Update ClamAV virus/trojan signatures using freshclam in user-space."""
    freshclam = _find_binary("freshclam")
    if not freshclam:
        return False, "freshclam no está instalado. Instala ClamAV primero."

    conf_path = _ensure_user_freshclam_config()
    user_db = _user_db_dir()
    if progress_cb:
        progress_cb("Conectando con servidores de firmas ClamAV...", 0.15)

    cmd = [
        freshclam,
        f"--config-file={conf_path}",
        f"--datadir={user_db}",
    ]

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        return False, f"No se pudo iniciar freshclam: {exc}"

    output_lines: list[str] = []
    step = 0.20
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if cancel_event and cancel_event.is_set():
                proc.terminate()
                return False, "Actualización de base de datos cancelada."
            line = raw_line.strip()
            if not line:
                continue
            output_lines.append(line)
            step = min(0.92, step + 0.08)
            if progress_cb:
                short_line = line[:75] + ("..." if len(line) > 75 else "")
                progress_cb(f"Actualizando firmas: {short_line}", step)
        rc = proc.wait()
    except Exception as exc:
        return False, f"Error durante freshclam: {exc}"

    if rc == 0:
        if progress_cb:
            progress_cb("Base de datos de firmas actualizada correctamente.", 1.0)
        return True, "Base de datos de virus y troyanos actualizada."

    tail = " | ".join(output_lines[-3:]) if output_lines else f"código {rc}"
    return False, f"Error al actualizar firmas ({tail})"


def install_clamav_with_brew(
    progress_cb: Optional[ProgressCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[bool, str]:
    """Install ClamAV via Homebrew and download the initial signature database."""
    brew = _find_binary("brew")
    if not brew:
        return False, "Homebrew no encontrado en /opt/homebrew/bin/brew ni en PATH."

    if progress_cb:
        progress_cb("Instalando motor ClamAV con Homebrew (puede tardar 1-2 min)...", 0.1)

    try:
        proc = subprocess.Popen(
            [brew, "install", "clamav"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        return False, f"No se pudo ejecutar brew: {exc}"

    output_lines: list[str] = []
    step = 0.15
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if cancel_event and cancel_event.is_set():
                proc.terminate()
                return False, "Instalación cancelada."
            line = raw_line.strip()
            if not line:
                continue
            output_lines.append(line)
            if "==>" in line or "Pouring" in line or "Installing" in line:
                step = min(0.65, step + 0.08)
                if progress_cb:
                    progress_cb(f"Homebrew: {line[:70]}", step)
        rc = proc.wait()
    except Exception as exc:
        return False, f"Error instalando ClamAV: {exc}"

    if rc != 0:
        tail = " | ".join(output_lines[-3:]) if output_lines else f"código {rc}"
        return False, f"brew install clamav falló: {tail}"

    if progress_cb:
        progress_cb("ClamAV instalado. Descargando base de datos inicial...", 0.7)

    ok_db, msg_db = update_virus_database(progress_cb=progress_cb, cancel_event=cancel_event)
    if not ok_db:
        return False, f"ClamAV instalado, pero falló la descarga de firmas: {msg_db}"

    return True, "ClamAV y base de datos de firmas instalados y listos."


def _is_user_trashable(path_str: str) -> bool:
    try:
        p = Path(path_str).resolve()
        home = Path.home().resolve()
        return p == home or home in p.parents or str(p).startswith("/tmp/") or str(p).startswith("/private/tmp/")
    except Exception:
        return False


def _load_ignored_paths() -> set[str]:
    f = _ignored_paths_file()
    if not f.is_file():
        return set()
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return {str(x) for x in data}
    except Exception:
        pass
    return set()


def get_ignored_paths() -> list[str]:
    """Returns sorted list of user-trusted security paths."""
    return sorted(_load_ignored_paths())


def ignore_finding_path(path: str) -> tuple[bool, str]:
    """Persist a user-trusted path in the local allowlist."""
    try:
        ignored = _load_ignored_paths()
        ignored.add(path)
        _ignored_paths_file().write_text(
            json.dumps(sorted(ignored), indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return True, f"Marcado como confiable: {os.path.basename(path)}"
    except Exception as exc:
        return False, f"No se pudo guardar en la lista de confianza: {exc}"


def remove_ignored_path(path: str) -> tuple[bool, str]:
    """Removes a path from the user-trusted security allowlist."""
    try:
        ignored = _load_ignored_paths()
        ignored.discard(path)
        _ignored_paths_file().write_text(
            json.dumps(sorted(ignored), indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return True, f"Eliminado de rutas confiables: {os.path.basename(path)}"
    except Exception as exc:
        return False, f"No se pudo actualizar la lista de confianza: {exc}"


def _get_codesign_publisher(binary_path: str) -> tuple[bool, str]:
    """Return (is_valid_signature, publisher_name) using macOS codesign (fails closed on error)."""
    if not binary_path or not os.path.exists(binary_path):
        return False, "Archivo inexistente"
    target = binary_path
    if ".app/Contents/" in binary_path:
        target = binary_path.split(".app/Contents/", 1)[0] + ".app"
    try:
        verify = subprocess.run(
            ["/usr/bin/codesign", "-v", target],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if verify.returncode != 0:
            return False, "Sin firma digital válida"
        info = subprocess.run(
            ["/usr/bin/codesign", "-dvv", target],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in (info.stderr or "").splitlines():
            if line.startswith("Authority="):
                return True, line.split("=", 1)[1].strip()
        return True, "Firmado (macOS)"
    except Exception:
        return False, "No se pudo verificar firma"


def _codesign_is_valid(binary_path: str) -> bool:
    valid, _ = _get_codesign_publisher(binary_path)
    return valid


def run_macos_persistence_audit(
    progress_cb: Optional[ProgressCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> list[ThreatFinding]:
    """Audit macOS LaunchAgents/Daemons and user drop zones for suspicious persistence."""
    findings: list[ThreatFinding] = []
    ignored_paths = _load_ignored_paths()
    idx = 0

    plist_dirs = [
        Path.home() / "Library" / "LaunchAgents",
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
    ]

    if progress_cb:
        progress_cb("Auditando LaunchAgents y LaunchDaemons de macOS...", 0.25)

    for folder in plist_dirs:
        if cancel_event and cancel_event.is_set():
            return findings
        if not folder.is_dir():
            continue
        try:
            folder_entries = list(folder.iterdir())
        except PermissionError:
            continue
        for entry in folder_entries:
            if cancel_event and cancel_event.is_set():
                return findings
            if entry.suffix.lower() != ".plist" or not entry.is_file():
                continue
            if str(entry) in ignored_paths:
                continue
            try:
                with open(entry, "rb") as fh:
                    plist = plistlib.load(fh)
            except Exception:
                continue

            prog_args = plist.get("ProgramArguments")
            program = plist.get("Program")
            cmd_parts: list[str] = []
            if isinstance(program, str):
                cmd_parts.append(program)
            if isinstance(prog_args, list):
                cmd_parts.extend(str(x) for x in prog_args)

            full_cmd = " ".join(cmd_parts)
            lower_cmd = full_cmd.lower()
            exe_target = cmd_parts[0] if cmd_parts else ""

            suspicious_reasons: list[str] = []
            high_risk_pattern = False
            publisher = "Desconocido"
            if any(tok in lower_cmd for tok in SUSPICIOUS_CMD_TOKENS):
                suspicious_reasons.append("Ejecuta comando o script en línea potencialmente riesgoso")
                high_risk_pattern = True
            if exe_target and ("/." in exe_target or exe_target.startswith("/tmp/") or exe_target.startswith("/var/tmp/")):
                suspicious_reasons.append("Apunta a un binario en carpeta oculta o temporal")
                high_risk_pattern = True
            if (
                exe_target
                and exe_target.startswith("/")
                and os.path.isfile(exe_target)
                and not exe_target.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Applications/", "/opt/homebrew/"))
            ):
                sig_ok, publisher = _get_codesign_publisher(exe_target)
                if not sig_ok:
                    suspicious_reasons.append("Binario de inicio sin firma digital válida")

            if suspicious_reasons:
                idx += 1
                is_recommended_disable = high_risk_pattern or publisher in ("Sin firma digital válida", "No se pudo verificar firma")
                findings.append(
                    ThreatFinding(
                        id=f"audit_{idx}",
                        name=entry.name,
                        path=str(entry),
                        threat_name="Persistencia sospechosa (LaunchAgent/Daemon)",
                        severity="critical" if high_risk_pattern else "warning",
                        source="Auditoría macOS",
                        detail=f"{'; '.join(suspicious_reasons)}. Comando: {full_cmd[:120]}",
                        publisher=publisher,
                        recommendation="disable" if is_recommended_disable else "review",
                        recommendation_badge=(
                            "🟠 RECOMENDADO: DESACTIVAR"
                            if is_recommended_disable
                            else "🟡 REVISAR ANTES DE ACTUAR"
                        ),
                        recommendation_reason=(
                            "Patrón típico de adware/troyano o binario sin firma de desarrollador conocido. "
                            "Desactivarlo no daña macOS y se puede recuperar desde la Papelera si lo necesitases."
                            if is_recommended_disable
                            else "Verifica si reconoces esta aplicación; si es tuya pulsa «Confiar», si no, «Desactivar»."
                        ),
                        can_trash=_is_user_trashable(str(entry)) or str(entry).startswith(("/Library/LaunchAgents/", "/Library/LaunchDaemons/")),
                    )
                )

    if progress_cb:
        progress_cb("Revisando scripts y binarios ocultos en Descargas y /tmp...", 0.65)

    drop_zones = [Path.home() / "Downloads", Path("/tmp")]
    for zone in drop_zones:
        if cancel_event and cancel_event.is_set():
            return findings
        if not zone.is_dir():
            continue
        try:
            entries = list(zone.iterdir())
        except PermissionError:
            continue
        for entry in entries:
            if cancel_event and cancel_event.is_set():
                return findings
            if not entry.is_file():
                continue
            if str(entry) in ignored_paths:
                continue
            name = entry.name
            is_hidden_exec = name.startswith(".") and name not in {".DS_Store", ".localized"} and os.access(entry, os.X_OK)
            is_risky_script = entry.suffix.lower() in RISKY_SCRIPT_EXTENSIONS and zone == Path("/tmp")
            if is_hidden_exec or is_risky_script:
                idx += 1
                findings.append(
                    ThreatFinding(
                        id=f"audit_{idx}",
                        name=name,
                        path=str(entry),
                        threat_name="Ejecutable oculto o script en zona temporal",
                        severity="warning",
                        source="Auditoría macOS",
                        detail=f"Archivo ejecutable inusual detectado en {zone}.",
                        publisher="Sin firma digital",
                        recommendation="delete",
                        recommendation_badge="🟠 RECOMENDADO: ENVIAR A PAPELERA",
                        recommendation_reason=(
                            "Los archivos ejecutables ocultos en Descargas o /tmp rara vez pertenecen a apps legítimas. "
                            "Enviarlo a la Papelera es seguro."
                        ),
                        can_trash=_is_user_trashable(str(entry)),
                    )
                )

    if progress_cb:
        progress_cb("Auditoría nativa de macOS completada.", 1.0)

    return findings


def get_quick_scan_targets() -> list[str]:
    """Return high-risk user directories for fast malware/trojan scanning."""
    candidates = [
        Path.home() / "Downloads",
        Path.home() / "Desktop",
        Path.home() / "Library" / "LaunchAgents",
        Path("/tmp"),
    ]
    return [str(p) for p in candidates if p.exists()]


def run_security_scan(
    mode: str,
    targets: Optional[list[str]] = None,
    include_macos_audit: bool = True,
    progress_cb: Optional[ProgressCallback] = None,
    cancel_event: Optional[threading.Event] = None,
) -> SecurityScanReport:
    """Run ClamAV scan and/or macOS persistence audit."""
    started_ts = time.monotonic()
    started_str = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    findings: list[ThreatFinding] = []
    files_scanned = 0
    ignored_paths = _load_ignored_paths()

    if mode == "audit_only":
        audit_findings = run_macos_persistence_audit(progress_cb=progress_cb, cancel_event=cancel_event)
        return SecurityScanReport(
            mode="Auditoría macOS",
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=0,
            findings=audit_findings,
            cancelled=bool(cancel_event and cancel_event.is_set()),
        )

    status = get_engine_status()
    if not status.clamscan_path:
        return SecurityScanReport(
            mode=mode,
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=0,
            error_message="ClamAV (clamscan) no está instalado. Pulsa «Instalar ClamAV + DB».",
        )

    if not status.db_ready:
        return SecurityScanReport(
            mode=mode,
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=0,
            error_message="La base de datos de firmas no existe todavía. Pulsa «Actualizar Base de Datos».",
        )

    scan_targets = targets or get_quick_scan_targets()
    if not scan_targets:
        return SecurityScanReport(
            mode=mode,
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=0,
            error_message="No se encontraron rutas válidas para escanear.",
        )

    if include_macos_audit:
        if progress_cb:
            progress_cb("Fase 1/2: Ejecutando auditoría de persistencia macOS...", 0.08)
        findings.extend(run_macos_persistence_audit(cancel_event=cancel_event))
        if cancel_event and cancel_event.is_set():
            return SecurityScanReport(
                mode=mode,
                started_at=started_str,
                duration_sec=round(time.monotonic() - started_ts, 2),
                files_scanned=0,
                findings=findings,
                cancelled=True,
            )

    if progress_cb:
        progress_cb("Fase 2/2: Cargando firmas de virus y troyanos (ClamAV)...", 0.18)

    cmd = [
        status.clamscan_path,
        f"--database={status.db_dir}",
        "-r",
        "--exclude-dir=^/proc",
        "--exclude-dir=/\\.git/",
        "--max-filesize=100M",
        "--max-scansize=250M",
        *scan_targets,
    ]

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        return SecurityScanReport(
            mode=mode,
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=0,
            findings=findings,
            error_message=f"No se pudo ejecutar clamscan: {exc}",
        )

    clam_idx = 0
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if cancel_event and cancel_event.is_set():
                proc.terminate()
                return SecurityScanReport(
                    mode=mode,
                    started_at=started_str,
                    duration_sec=round(time.monotonic() - started_ts, 2),
                    files_scanned=files_scanned,
                    findings=findings,
                    cancelled=True,
                )
            line = raw_line.strip()
            if not line:
                continue

            if line.endswith(" FOUND") and ": " in line:
                file_part, sig_part = line.rsplit(": ", 1)
                if file_part in ignored_paths:
                    continue
                sig_name = sig_part[:-6].strip()
                clam_idx += 1
                findings.append(
                    ThreatFinding(
                        id=f"clam_{clam_idx}",
                        name=os.path.basename(file_part) or file_part,
                        path=file_part,
                        threat_name=sig_name,
                        severity="critical",
                        source="ClamAV",
                        detail="Firma maliciosa detectada por el motor antivirus ClamAV.",
                        publisher="Amenaza confirmada (ClamAV)",
                        recommendation="delete",
                        recommendation_badge="🔴 RECOMENDADO: ELIMINAR YA",
                        recommendation_reason=(
                            "Coincide exactamente con una firma oficial de virus o troyano. "
                            "AERO recomienda enviarlo a la Papelera de inmediato."
                        ),
                        can_trash=_is_user_trashable(file_part),
                    )
                )
            elif line.startswith("Scanned files:"):
                try:
                    files_scanned = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif ": OK" in line or ": Empty file" in line:
                files_scanned += 1
                if progress_cb and files_scanned % 10 == 0:
                    fname = os.path.basename(line.split(":", 1)[0])
                    # Smooth monotonic asymptotic curve from 0.22 -> 0.95 (never loops backwards)
                    prog = 0.22 + 0.73 * (1.0 - 1.0 / (1.0 + files_scanned / 350.0))
                    progress_cb(
                        f"Escaneando ({files_scanned} archivos): {fname[:45]}",
                        min(0.95, prog),
                    )
        proc.wait()
    except Exception as exc:
        return SecurityScanReport(
            mode=mode,
            started_at=started_str,
            duration_sec=round(time.monotonic() - started_ts, 2),
            files_scanned=files_scanned,
            findings=findings,
            error_message=f"Error durante el escaneo: {exc}",
        )

    if progress_cb:
        progress_cb("Escaneo de seguridad completado.", 1.0)

    return SecurityScanReport(
        mode=mode,
        started_at=started_str,
        duration_sec=round(time.monotonic() - started_ts, 2),
        files_scanned=files_scanned,
        findings=findings,
        cancelled=False,
    )


def trash_threat_file(path: str) -> tuple[bool, str]:
    """Safely move a detected threat file (or LaunchAgent/Daemon) to the macOS Trash."""
    if not os.path.exists(path):
        return False, "El archivo ya no existe en disco."

    uid = os.getuid()
    if _is_user_trashable(path):
        try:
            if path.endswith(".plist") and "/Library/LaunchAgents/" in path:
                bootout = subprocess.run(
                    ["/bin/launchctl", "bootout", f"gui/{uid}", path],
                    capture_output=True,
                    timeout=5,
                    check=False,
                )
                if bootout.returncode != 0:
                    subprocess.run(
                        ["/bin/launchctl", "unload", path],
                        capture_output=True,
                        timeout=5,
                        check=False,
                    )
            send2trash(path)
            record_cleaning_event(0, 1, action=f"Seguridad: Cuarentena en Papelera ({os.path.basename(path)})")
            return True, f"Enviado a la Papelera: {os.path.basename(path)}"
        except Exception as exc:
            return False, f"No se pudo enviar a la Papelera: {exc}"

    if path.startswith(("/Library/LaunchAgents/", "/Library/LaunchDaemons/")):
        trash_dest = str(Path.home() / ".Trash" / f"{os.path.basename(path)}.{int(time.time())}")
        q_path = shlex.quote(path)
        q_dest = shlex.quote(trash_dest)
        domain_target = "system" if path.startswith("/Library/LaunchDaemons/") else f"gui/{uid}"
        shell_cmd = (
            f"/bin/launchctl bootout {domain_target} {q_path} >/dev/null 2>&1 "
            f"|| /bin/launchctl unload {q_path} >/dev/null 2>&1 || true; "
            f"/bin/mv {q_path} {q_dest}"
        )
        applescript = f"do shell script {json.dumps(shell_cmd)} with administrator privileges"
        try:
            res = subprocess.run(
                ["/usr/bin/osascript", "-e", applescript],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if res.returncode == 0:
                record_cleaning_event(0, 1, action=f"Seguridad: Desactivado servicio ({os.path.basename(path)})")
                return True, f"Desactivado y movido a la Papelera: {os.path.basename(path)}"
            err = (res.stderr or "").strip()
            if "User canceled" in err or "-128" in err:
                return False, "Acción cancelada por el usuario."
            return False, f"No se pudo desactivar: {err or 'error de permisos'}"
        except Exception as exc:
            return False, f"Error solicitando permisos: {exc}"

    return False, "Por seguridad, este archivo del sistema debe revisarse manualmente."
