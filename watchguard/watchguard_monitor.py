#!/usr/bin/env python3
"""
Monitor de endpoints WatchGuard Endpoint Security (WatchGuard Cloud API).

- Obtiene token OAuth2 (client_credentials) con Access ID / Password.
- Lista dispositivos + estado de protección y los filtra por grupo
  (campo custom_group_folder_path, p.ej. "All\\Servidores\\Lima").
- Genera un resumen por grupo y una lista de alertas:
    * Eventos de seguridad (malware, exploits, IOA, phishing, etc.).
    * Riesgos de estado: sin protección, protección/catálogo desactualizado,
      sin conexión hace N días, aislado, reinicio pendiente, sin licencia.
- Guarda las alertas ya notificadas (archivo de estado) para avisar solo lo nuevo.
- Notifica opcionalmente vía webhook (Slack / Teams / Google Chat compatible).

Credenciales: SOLO por variables de entorno (nunca en el código ni en git).
    WG_ACCOUNT_ID       ID de cuenta WatchGuard Cloud (WGC-x-xxxx o ACC-xxxx)
    WG_ACCESS_ID        Access ID (read-only recomendado)
    WG_ACCESS_PASSWORD  Password del Access ID
    WG_API_KEY          API Key
    WG_REGION           usa | deu | jpn   (por defecto usa)
    WG_PRODUCT          auto (por defecto, detecta) | wes (WatchGuard EPDR/EDR/EPP)
                        | aether (Panda Adaptive Defense 360 / Aether)
    WG_DEFAULT_GROUP    grupo(s) por defecto, separados por ';' (ej. All\\Luna)
    WG_WEBHOOK_URL      (opcional) webhook para notificar alertas

Docs: https://www.watchguard.com/help/docs/API/Content/en-US/endpoint_security/WES_endpoint_security/v1/WES_endpoint_security.html
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# Catálogos (enumeraciones de la documentación oficial, API v1)
# --------------------------------------------------------------------------- #
REGIONS = {"usa": "api.usa.cloud.watchguard.com",
           "deu": "api.deu.cloud.watchguard.com",
           "jpn": "api.jpn.cloud.watchguard.com"}
PRODUCT_PATH = {"wes": "/rest/endpoint-security/management/api/v1",
                "aether": "/rest/aether-endpoint-security/aether-mgmt/api/v1"}

EVENT_TYPES = {
    1: "Malware", 2: "PUP", 3: "Programa bloqueado", 4: "Exploit",
    5: "Bloqueado por política avanzada", 6: "Virus", 7: "Spyware",
    8: "Herramienta de hacking (AV)", 9: "Phishing", 10: "Sospechoso",
    11: "Acción peligrosa", 12: "Cookie de rastreo", 13: "URL maliciosa",
    14: "Otro evento (AV)", 15: "Intento de intrusión", 16: "Conexión bloqueada",
    17: "Dispositivo bloqueado", 18: "Indicador de ataque (IOA)",
    19: "Protección contra ataques de red",
}
# Severidad asignada por tipo de evento (criterio propio, ajustable)
EVENT_SEVERITY = {1: "CRITICA", 4: "CRITICA", 6: "CRITICA", 18: "CRITICA",
                  15: "ALTA", 19: "ALTA", 9: "ALTA", 11: "ALTA", 7: "ALTA",
                  8: "ALTA", 13: "MEDIA", 2: "MEDIA", 10: "MEDIA", 5: "MEDIA",
                  3: "BAJA", 12: "BAJA", 14: "MEDIA", 16: "BAJA", 17: "BAJA"}
DEFAULT_EVENT_TYPES = [1, 2, 4, 6, 7, 8, 9, 10, 11, 13, 15, 18, 19]

PROTECTION_STATUS = {0: "Sin protección/sin info", 1: "Activada", 2: "Desactivada",
                     3: "Error", 4: "Error de instalación", 5: "Sin licencia",
                     6: "No disponible"}
ISOLATION = {0: "No aislado", 1: "Aislado", 2: "Aplicando aislamiento",
             3: "Quitando aislamiento"}
PLATFORM = {1: "Windows", 2: "Linux", 3: "macOS", 4: "Android", 5: "iOS"}
DEVICE_TYPE = {1: "Estación", 2: "Laptop", 3: "Servidor", 4: "Móvil"}
LICENSE = {0: "Asignada", 1: "No asignada", 2: "Desasignada manual",
           3: "Desasignada auto"}
ACTION = {0: "Permitido", 1: "Cuarentena", 2: "Bloqueado", 3: "Proceso terminado",
          4: "Ignorado", 5: "Desinfectado", 6: "Eliminado", 7: "Restaurado",
          8: "Permitido (lista blanca)", 9: "Escritura bloqueada",
          10: "Acción de usuario pendiente", 11: "Desinstalado",
          13: "Bloqueado tras proceso", 14: "Bloqueado inmediato",
          15: "Permitido por usuario", 16: "Detectado, reinicio pendiente",
          17: "Permitido por administrador", 21: "Proceso suspendido",
          1009: "Reportado", 1012: "URL bloqueada"}
# Acciones que implican que la amenaza NO fue contenida
UNCONTAINED_ACTIONS = {0, 4, 8, 10, 15, 16, 17, 1009}

SEV_ORDER = {"CRITICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3}


# --------------------------------------------------------------------------- #
# Cliente API
# --------------------------------------------------------------------------- #
class WatchGuardAPI:
    PAGE = 1000

    def __init__(self, account_id, access_id, password, api_key,
                 region="usa", product="auto", timeout=60):
        if region not in REGIONS:
            raise ValueError(f"Región inválida: {region} (usa|deu|jpn)")
        self.host = REGIONS[region]
        if product not in PRODUCT_PATH and product != "auto":
            raise ValueError(f"Producto inválido: {product} (auto|wes|aether)")
        self.account_id = account_id
        self.product = product
        self._base = None if product == "auto" else self._base_for(product)
        self._access_id, self._password, self._api_key = access_id, password, api_key
        self.timeout = timeout
        self._token = None

    def _request(self, method, url, headers, data=None):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise RuntimeError(f"HTTP {e.code} en {url.split('?')[0]}: {detail}") from None

    def _base_for(self, product):
        return f"https://{self.host}{PRODUCT_PATH[product]}/accounts/{self.account_id}"

    @property
    def base(self):
        """Con product='auto' detecta si la cuenta usa la API de WatchGuard
        Endpoint Security (EPDR/EDR/EPP) o la de Panda Aether (Adaptive Defense 360)."""
        if self._base is None:
            errors = []
            for prod in ("wes", "aether"):
                self._base = self._base_for(prod)
                try:
                    self._request("GET", f"{self._base}/devices?$top=1",
                                  self._auth_headers())
                    self.product = prod
                    return self._base
                except RuntimeError as e:
                    errors.append(f"{prod}: {e}")
            self._base = None
            raise RuntimeError("No se pudo detectar el producto. " + " | ".join(errors))
        return self._base

    def _auth_headers(self):
        return {"Accept": "application/json", "Content-Type": "application/json",
                "WatchGuard-API-Key": self._api_key,
                "Authorization": f"Bearer {self.token()}"}

    def token(self):
        if self._token:
            return self._token
        basic = base64.b64encode(f"{self._access_id}:{self._password}".encode()).decode()
        data = urllib.parse.urlencode({"grant_type": "client_credentials",
                                       "scope": "api-access"}).encode()
        resp = self._request("POST", f"https://{self.host}/oauth/token",
                             {"Accept": "application/json",
                              "Content-Type": "application/x-www-form-urlencoded",
                              "Authorization": f"Basic {basic}"}, data)
        self._token = resp["access_token"]
        return self._token

    def get(self, path, params=None):
        q = ""
        if params:
            # La API usa parámetros OData con '$' literal
            q = "?" + "&".join(f"{k}={urllib.parse.quote(str(v), safe='+')}"
                               for k, v in params.items())
        return self._request("GET", f"{self.base}{path}{q}", self._auth_headers())

    def _paged(self, path, extra=None):
        out, skip = [], 0
        while True:
            params = {"$top": self.PAGE, "$skip": skip, "$count": "true"}
            params.update(extra or {})
            resp = self.get(path, params)
            data = resp.get("data") or []
            out.extend(data)
            total = resp.get("total_items")
            skip += len(data)
            if not data or len(data) < self.PAGE or (total is not None and skip >= total):
                return out

    def devices(self):
        return self._paged("/devices", {"$config": "true"})

    def protection_status(self):
        return self._paged("/devicesprotectionstatus")

    def security_events(self, ev_type, period):
        return self.get(f"/securityevents/{ev_type}/export/{period}").get("data") or []

    def security_overview(self, period):
        return self.get(f"/securityoverview/{period}")


# --------------------------------------------------------------------------- #
# Lógica de resumen y alertas
# --------------------------------------------------------------------------- #
def _parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def group_of(dev):
    return dev.get("custom_group_folder_path") or "(sin grupo)"


def matches_group(dev, groups):
    if not groups:
        return True
    path = group_of(dev).lower()
    return any(g.lower() in path for g in groups)


def merge_devices(devices, status):
    by_id = {s.get("device_id"): s for s in status}
    merged = []
    for d in devices:
        m = dict(d)
        for k, v in (by_id.get(d.get("device_id")) or {}).items():
            m.setdefault(k, v)
        merged.append(m)
    return merged


def device_alerts(dev, offline_days, now):
    alerts = []
    host = dev.get("host_name", "?")

    def add(sev, kind, msg):
        alerts.append({"key": f"state:{dev.get('device_id')}:{kind}", "severity": sev,
                       "type": kind, "host": host, "group": group_of(dev),
                       "message": msg, "date": now.isoformat()})

    aps = dev.get("accumulated_protection_status")
    if aps is not None and aps != 1:
        add("CRITICA", "proteccion", f"Protección: {PROTECTION_STATUS.get(aps, aps)}")
    if dev.get("file_antivirus_status") not in (None, 1, 6):
        add("ALTA", "antivirus",
            f"Antivirus: {PROTECTION_STATUS.get(dev['file_antivirus_status'])}")
    if dev.get("protection_engine_update_status") == 1:
        ver = dev.get("protection_engine_version")
        add("MEDIA", "motor_desactualizado",
            "Motor de protección desactualizado" + (f" ({ver})" if ver else ""))
    if dev.get("knowledge_catalog_update_status") == 1:
        add("MEDIA", "catalogo_desactualizado", "Catálogo de conocimiento desactualizado")
    last = _parse_dt(dev.get("last_connection") or dev.get("last_connection_date"))
    if last and (now - last).days >= offline_days:
        add("ALTA", "sin_conexion", f"Sin conexión hace {(now - last).days} días")
    if dev.get("isolation_state") in (1, 2):
        add("ALTA", "aislado", ISOLATION[dev["isolation_state"]])
    if dev.get("license_status") not in (None, 0):
        add("ALTA", "licencia", f"Licencia: {LICENSE.get(dev['license_status'])}")
    if dev.get("reboot_requested"):
        add("BAJA", "reinicio", "Reinicio pendiente")
    if dev.get("reinstall_protection_requested") or dev.get("reinstall_agent_requested"):
        add("MEDIA", "reinstalacion", "Reinstalación de agente/protección pendiente")
    return alerts


def event_alert(ev, ev_type, dev_by_id):
    dev = dev_by_id.get(ev.get("device_id"), {})
    action = ev.get("action")
    sev = EVENT_SEVERITY.get(ev_type, "MEDIA")
    if ev.get("was_run") or (action in UNCONTAINED_ACTIONS and ev_type != 18):
        sev = "CRITICA" if sev in ("CRITICA", "ALTA") else "ALTA"
    item = ev.get("malware_name") or ev.get("item_name") or ev.get("rule_name") or ""
    parts = [EVENT_TYPES.get(ev_type, str(ev_type))]
    if item:
        parts.append(item)
    if action is not None:
        parts.append(f"acción: {ACTION.get(action, action)}")
    if ev.get("was_run"):
        parts.append("SE EJECUTÓ")
    if ev.get("accessed_data"):
        parts.append("accedió a datos")
    if ev.get("made_external_connections"):
        parts.append("conexiones externas")
    if ev.get("rule_mitre"):
        parts.append(ev["rule_mitre"])
    eid = ev.get("event_id") or ev.get("id") or f"{ev.get('date')}:{ev.get('hash')}"
    return {"key": f"event:{ev_type}:{ev.get('device_id')}:{eid}", "severity": sev,
            "type": EVENT_TYPES.get(ev_type, str(ev_type)),
            "host": ev.get("host_name") or dev.get("host_name", "?"),
            "group": group_of(dev) if dev else "(desconocido)",
            "user": ev.get("user_name"), "path": ev.get("path"),
            "message": " | ".join(parts),
            "date": ev.get("date") or ev.get("security_event_date")}


def summarize(devs, now, offline_days):
    groups = defaultdict(list)
    for d in devs:
        groups[group_of(d)].append(d)
    out = {}
    for g, items in sorted(groups.items()):
        c = Counter()
        for d in items:
            last = _parse_dt(d.get("last_connection") or d.get("last_connection_date"))
            c["total"] += 1
            c["protegidos"] += d.get("accumulated_protection_status") == 1
            c["sin_proteccion"] += d.get("accumulated_protection_status") not in (None, 1)
            c["motor_desactualizado"] += d.get("protection_engine_update_status") == 1
            c["catalogo_desactualizado"] += d.get("knowledge_catalog_update_status") == 1
            c[f"offline_{offline_days}d+"] += bool(last and (now - last).days >= offline_days)
            c["aislados"] += d.get("isolation_state") in (1, 2)
            c["reinicio_pendiente"] += bool(d.get("reboot_requested"))
            c["sin_licencia"] += d.get("license_status") not in (None, 0)
        out[g] = {
            **dict(c),
            "por_plataforma": dict(Counter(PLATFORM.get(d.get("platform_id"), "?") for d in items)),
            "por_tipo": dict(Counter(DEVICE_TYPE.get(d.get("type") or d.get("device_type"), "?")
                                     for d in items)),
            "versiones_agente": dict(Counter(d.get("agent_version") or "?" for d in items)),
        }
    return out


def run(api, groups, period, event_types, offline_days, now=None):
    now = now or datetime.now(timezone.utc)
    devs = merge_devices(api.devices(), api.protection_status())
    selected = [d for d in devs if matches_group(d, groups)]
    dev_by_id = {d.get("device_id"): d for d in selected}

    alerts = [a for d in selected for a in device_alerts(d, offline_days, now)]
    errors = []
    for t in event_types:
        try:
            evs = api.security_events(t, period)
        except RuntimeError as e:  # tipo no soportado por la licencia, etc.
            errors.append(f"Eventos tipo {t} ({EVENT_TYPES.get(t)}): {e}")
            continue
        for ev in evs:
            if groups and ev.get("device_id") not in dev_by_id:
                continue
            alerts.append(event_alert(ev, t, dev_by_id))
    alerts.sort(key=lambda a: (SEV_ORDER.get(a["severity"], 9), a["host"]))
    return {"generated_at": now.isoformat(), "groups_filter": groups,
            "period_days": period, "total_devices_account": len(devs),
            "total_devices_selected": len(selected),
            "summary": summarize(selected, now, offline_days),
            "alerts": alerts, "errors": errors}


# --------------------------------------------------------------------------- #
# Estado (alertas ya notificadas) y salida
# --------------------------------------------------------------------------- #
def new_alerts(alerts, state_file):
    p = Path(state_file)
    seen = set(json.loads(p.read_text())) if p.exists() else set()
    fresh = [a for a in alerts if a["key"] not in seen]
    # Solo se conservan las claves vigentes: si un riesgo se resuelve y vuelve, se re-notifica
    p.write_text(json.dumps(sorted(a["key"] for a in alerts)))
    return fresh


def to_markdown(report, alerts, max_alerts=50):
    L = [f"# Reporte WatchGuard Endpoint Security — {report['generated_at'][:16]} UTC",
         f"Grupos: {', '.join(report['groups_filter']) or 'todos'} · "
         f"Equipos: {report['total_devices_selected']} de {report['total_devices_account']} · "
         f"Eventos últimos {report['period_days']} día(s)", "", "## Resumen por grupo"]
    for g, s in report["summary"].items():
        L.append(f"**{g}** — {s['total']} equipos · protegidos {s.get('protegidos', 0)} · "
                 f"sin protección {s.get('sin_proteccion', 0)} · "
                 f"motor desact. {s.get('motor_desactualizado', 0)} · "
                 f"catálogo desact. {s.get('catalogo_desactualizado', 0)} · "
                 + " · ".join(f"{k} {v}" for k, v in s.items() if k.startswith("offline_"))
                 + f" · aislados {s.get('aislados', 0)} · reinicio pend. "
                 f"{s.get('reinicio_pendiente', 0)} · sin licencia {s.get('sin_licencia', 0)}")
        L.append(f"  Plataformas: {s['por_plataforma']} · Tipos: {s['por_tipo']}")
    sev = Counter(a["severity"] for a in alerts)
    L += ["", f"## Alertas ({len(alerts)}) — " +
          ", ".join(f"{k}: {sev[k]}" for k in SEV_ORDER if sev[k])]
    icon = {"CRITICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAJA": "⚪"}
    for a in alerts[:max_alerts]:
        L.append(f"- {icon.get(a['severity'], '')} [{a['severity']}] {a['host']} "
                 f"({a['group']}): {a['message']}" + (f" · {a['date'][:16]}" if a.get('date') else ""))
    if len(alerts) > max_alerts:
        L.append(f"- … y {len(alerts) - max_alerts} más (ver JSON)")
    if report["errors"]:
        L += ["", "## Avisos de la API"] + [f"- {e}" for e in report["errors"]]
    return "\n".join(L)


def notify_webhook(url, text):
    data = json.dumps({"text": text}).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status


# --------------------------------------------------------------------------- #
# Datos de prueba (--mock) para validar sin credenciales
# --------------------------------------------------------------------------- #
class MockAPI:
    def devices(self):
        return [
            {"device_id": "d1", "host_name": "SRV-LIMA-01", "type": 3, "platform_id": 1,
             "agent_version": "1.12.0", "last_connection": "2026-12-17T01:00:00Z",
             "custom_group_folder_path": "All\\Peru\\Servidores", "license_status": 0},
            {"device_id": "d2", "host_name": "PC-LIMA-07", "type": 1, "platform_id": 1,
             "agent_version": "1.11.2", "last_connection": "2026-12-01T10:00:00Z",
             "custom_group_folder_path": "All\\Peru\\Usuarios", "license_status": 0},
            {"device_id": "d3", "host_name": "MAC-CDMX-02", "type": 2, "platform_id": 3,
             "agent_version": "1.12.0", "last_connection": "2026-12-16T22:00:00Z",
             "custom_group_folder_path": "All\\Mexico\\Usuarios", "license_status": 0},
        ]

    def protection_status(self):
        return [
            {"device_id": "d1", "accumulated_protection_status": 1, "file_antivirus_status": 1,
             "protection_engine_update_status": 2, "knowledge_catalog_update_status": 2,
             "isolation_state": 0, "reboot_requested": True},
            {"device_id": "d2", "accumulated_protection_status": 2, "file_antivirus_status": 2,
             "protection_engine_update_status": 1, "knowledge_catalog_update_status": 1,
             "isolation_state": 0},
            {"device_id": "d3", "accumulated_protection_status": 1, "file_antivirus_status": 1,
             "protection_engine_update_status": 2, "knowledge_catalog_update_status": 2,
             "isolation_state": 0},
        ]

    def security_events(self, t, period):
        if t == 1:
            return [{"event_id": 101, "device_id": "d1", "host_name": "SRV-LIMA-01",
                     "malware_name": "Trojan.GenericKD", "action": 1, "was_run": False,
                     "path": "C:\\Users\\x\\AppData\\tmp.exe", "date": "2026-12-16T14:02:00Z"}]
        if t == 18:
            return [{"event_id": 202, "device_id": "d2", "host_name": "PC-LIMA-07",
                     "rule_name": "Credential dumping (LSASS)", "action": 1,
                     "rule_mitre": "tactic: TA0006, technique: T1003",
                     "date": "2026-12-16T20:11:00Z"}]
        return []


# --------------------------------------------------------------------------- #
def main(argv=None):
    ap = argparse.ArgumentParser(description="Resumen y alertas de endpoints WatchGuard")
    ap.add_argument("-g", "--group", action="append", default=[],
                    help="Texto del grupo a incluir (coincidencia parcial en la ruta "
                         "custom_group_folder_path). Repetible. Sin -g = todos.")
    ap.add_argument("--period", type=int, choices=[1, 7], default=1,
                    help="Ventana de eventos: 1 = últimas 24 h, 7 = últimos 7 días")
    ap.add_argument("--event-types", default=",".join(map(str, DEFAULT_EVENT_TYPES)),
                    help="Tipos de eventos a consultar (coma). Ver EVENT_TYPES.")
    ap.add_argument("--offline-days", type=int, default=7)
    ap.add_argument("--min-severity", choices=list(SEV_ORDER), default="BAJA")
    ap.add_argument("--only-new", action="store_true",
                    help="Notificar solo alertas no vistas antes (usa --state-file)")
    ap.add_argument("--state-file", default=".wg_alert_state.json")
    ap.add_argument("--json", dest="json_out", help="Guardar reporte completo en JSON")
    ap.add_argument("--md", dest="md_out", help="Guardar reporte en Markdown")
    ap.add_argument("--notify", action="store_true", help="Enviar a WG_WEBHOOK_URL")
    ap.add_argument("--list-groups", action="store_true",
                    help="Listar grupos de endpoints y salir")
    ap.add_argument("--every", type=int, default=0, metavar="MIN",
                    help="Modo continuo: repetir cada MIN minutos (implica --only-new)")
    ap.add_argument("--mock", action="store_true", help="Usar datos de prueba")
    a = ap.parse_args(argv)

    if a.mock:
        api = MockAPI()
        now = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)
        cfg = {}
    else:
        # Credenciales: registro (registrar_api.py) y/o variables de entorno
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import wg_config
        cfg = wg_config.load_config()
        missing = wg_config.missing_required(cfg)
        if missing:
            sys.exit(f"Faltan credenciales: {', '.join(missing)}.\n"
                     f"Regístralas con: python3 {Path(__file__).parent / 'registrar_api.py'}")
        api = WatchGuardAPI(cfg["WG_ACCOUNT_ID"], cfg["WG_ACCESS_ID"],
                            cfg["WG_ACCESS_PASSWORD"], cfg["WG_API_KEY"],
                            cfg.get("WG_REGION", "usa"), cfg.get("WG_PRODUCT", "auto"))
        now = None

    if a.list_groups:
        for g, n in sorted(Counter(group_of(d) for d in api.devices()).items()):
            print(f"{n:>5}  {g}")
        return 0

    groups = a.group or [g.strip() for g in (cfg.get("WG_DEFAULT_GROUP") or "").split(";")
                         if g.strip()]
    types = [int(x) for x in a.event_types.split(",") if x.strip()]
    webhook = cfg.get("WG_WEBHOOK_URL") or os.environ.get("WG_WEBHOOK_URL")

    def cycle(only_new):
        if hasattr(api, "_token"):
            api._token = None  # el token dura 1 h: renovar en cada ciclo
        report = run(api, groups, a.period, types, a.offline_days, now)
        alerts = [x for x in report["alerts"]
                  if SEV_ORDER[x["severity"]] <= SEV_ORDER[a.min_severity]]
        if only_new:
            alerts = new_alerts(alerts, a.state_file)
        md = to_markdown(report, alerts)
        print(md, flush=True)
        if a.json_out:
            Path(a.json_out).write_text(json.dumps(report, indent=2, ensure_ascii=False))
        if a.md_out:
            Path(a.md_out).write_text(md)
        if a.notify and alerts:
            if not webhook:
                sys.exit("--notify requiere un webhook (regístralo con registrar_api.py)")
            notify_webhook(webhook, md)
        return 2 if any(x["severity"] == "CRITICA" for x in alerts) else 0

    if a.every > 0:
        import time
        print(f"Modo continuo: cada {a.every} min. Ctrl+C para detener.", flush=True)
        while True:
            try:
                cycle(True)
            except Exception as e:  # no detener el servicio por un fallo puntual
                print(f"[{datetime.now(timezone.utc).isoformat()}] Error: {e}", flush=True)
            time.sleep(a.every * 60)
    # Código de salida útil para cron/CI: 2 si hay alertas críticas
    return cycle(a.only_new)


if __name__ == "__main__":
    sys.exit(main())
