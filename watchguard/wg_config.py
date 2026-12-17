"""
Almacén de configuración/credenciales del monitor WatchGuard.

Dónde se guarda (fuera del repositorio, nunca en git):
    Linux/macOS: ~/.watchguard_monitor/credentials.env   (permisos 600)
    Windows:     %USERPROFILE%\\.watchguard_monitor\\credentials.env
    Otra ruta:   variable de entorno WG_CONFIG_FILE

Si el paquete `keyring` está instalado y se elige al registrar, la contraseña y la
API Key se guardan en el llavero del sistema (Windows Credential Manager,
macOS Keychain, Secret Service en Linux) y el archivo solo guarda datos no secretos.

Prioridad al leer: variables de entorno > llavero > archivo.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

KEYS = ["WG_ACCOUNT_ID", "WG_ACCESS_ID", "WG_ACCESS_PASSWORD", "WG_API_KEY",
        "WG_REGION", "WG_PRODUCT", "WG_WEBHOOK_URL", "WG_DEFAULT_GROUP",
        "WG_SECRETS_IN_KEYRING"]
SECRET_KEYS = ["WG_ACCESS_PASSWORD", "WG_API_KEY", "WG_WEBHOOK_URL"]
REQUIRED = ["WG_ACCOUNT_ID", "WG_ACCESS_ID", "WG_ACCESS_PASSWORD", "WG_API_KEY"]
KEYRING_SERVICE = "watchguard_monitor"


def config_path() -> Path:
    return Path(os.environ.get("WG_CONFIG_FILE")
                or Path.home() / ".watchguard_monitor" / "credentials.env")


def _keyring():
    try:
        import keyring  # type: ignore
        return keyring
    except Exception:
        return None


def keyring_available() -> bool:
    return _keyring() is not None


def _read_file(p: Path) -> dict:
    data = {}
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def load_config() -> dict:
    cfg = _read_file(config_path())
    if cfg.get("WG_SECRETS_IN_KEYRING") == "1" and (kr := _keyring()):
        for k in SECRET_KEYS:
            v = kr.get_password(KEYRING_SERVICE, f"{cfg.get('WG_ACCOUNT_ID', '')}:{k}")
            if v:
                cfg[k] = v
    for k in KEYS:
        if os.environ.get(k):
            cfg[k] = os.environ[k]
    cfg.setdefault("WG_REGION", "usa")
    cfg.setdefault("WG_DEFAULT_GROUP", "All\\Luna")
    cfg.setdefault("WG_PRODUCT", "auto")
    return cfg


def missing_required(cfg: dict) -> list:
    return [k for k in REQUIRED if not cfg.get(k)]


def save_config(cfg: dict, use_keyring: bool = False) -> Path:
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, stat.S_IRWXU)
    except OSError:
        pass
    to_file = {k: cfg.get(k, "") for k in KEYS if k != "WG_SECRETS_IN_KEYRING"}
    if use_keyring:
        kr = _keyring()
        if not kr:
            raise RuntimeError("El paquete 'keyring' no está instalado (pip install keyring)")
        for k in SECRET_KEYS:
            name = f"{cfg['WG_ACCOUNT_ID']}:{k}"
            if cfg.get(k):
                kr.set_password(KEYRING_SERVICE, name, cfg[k])
            to_file[k] = ""
        to_file["WG_SECRETS_IN_KEYRING"] = "1"
    lines = ["# Credenciales del monitor WatchGuard. NO subir a git ni compartir.",
             "# Generado por registrar_api.py"]
    lines += [f"{k}={v}" for k, v in to_file.items()]
    # Crear con permisos 600 desde el inicio
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def delete_config() -> bool:
    p = config_path()
    cfg = _read_file(p)
    if cfg.get("WG_SECRETS_IN_KEYRING") == "1" and (kr := _keyring()):
        for k in SECRET_KEYS:
            try:
                kr.delete_password(KEYRING_SERVICE, f"{cfg.get('WG_ACCOUNT_ID', '')}:{k}")
            except Exception:
                pass
    if p.exists():
        p.unlink()
        return True
    return False


def mask(value: str | None) -> str:
    if not value:
        return "(vacío)"
    return "••••••••" + value[-3:] if len(value) > 10 else "••••••"
