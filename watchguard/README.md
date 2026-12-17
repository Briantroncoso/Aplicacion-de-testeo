# Monitor WatchGuard Endpoint Security

Script (solo librería estándar de Python 3.8+) que consulta la API REST de WatchGuard Cloud y entrega:

- **Resumen por grupo** de endpoints: total, protegidos/sin protección, motor y catálogo desactualizados, sin conexión > N días, aislados, reinicio pendiente, licencia, plataformas y tipos.
- **Alertas** priorizadas (CRÍTICA/ALTA/MEDIA/BAJA):
  - Eventos de seguridad: malware, exploits, virus, spyware, phishing, IOA, intrusiones, ataques de red, URLs maliciosas, etc.
  - Riesgos de estado del equipo (protección desactivada, desactualizado, offline, aislado, sin licencia).
- **Notificación** solo de alertas nuevas (`--only-new`) vía webhook (`--notify`).

## Requisitos en WatchGuard Cloud
1. *Administration > Managed Access > Enable API Access*.
2. Copiar **Account ID**, **API Key** y un **Access ID + Password de solo lectura** (read-only es suficiente).
3. La URL base indica la región: `api.usa…`, `api.deu…` o `api.jpn…`.

## Uso
```bash
cp watchguard/.env.example .env   # completar valores (no se sube a git)
set -a; source .env; set +a

# Resumen + alertas del grupo "Peru" (coincidencia parcial con la ruta del grupo)
python3 watchguard/watchguard_monitor.py -g Peru

# Últimos 7 días, solo ALTA o superior, guardando JSON y Markdown
python3 watchguard/watchguard_monitor.py -g "Servidores" --period 7 --min-severity ALTA \
    --json reporte.json --md reporte.md

# Monitoreo (cron cada hora): notificar solo alertas nuevas
python3 watchguard/watchguard_monitor.py -g Peru --only-new --notify

# Prueba sin credenciales
python3 watchguard/watchguard_monitor.py --mock -g Peru
```
Código de salida `2` si hay alertas CRÍTICAS (útil para cron/CI).

Ejemplo de cron (cada hora en el minuto 7):
```
7 * * * * cd /ruta/repo && set -a && . ./.env && set +a && python3 watchguard/watchguard_monitor.py -g Peru --only-new --notify >> /var/log/wg_monitor.log 2>&1
```

## Endpoints usados (Endpoint Security Management API v1)
| Uso | Endpoint |
|---|---|
| Token | `POST https://{region}/oauth/token` (Basic AccessID:Password, `grant_type=client_credentials&scope=api-access`) |
| Dispositivos | `GET /rest/endpoint-security/management/api/v1/accounts/{accountId}/devices` |
| Estado protección | `GET …/accounts/{accountId}/devicesprotectionstatus` |
| Eventos | `GET …/accounts/{accountId}/securityevents/{type}/export/{period}` (period 1 o 7) |

El grupo se toma del campo `custom_group_folder_path` del dispositivo (ej. `All\Peru\Servidores`).
Para Panda Aether usar `WG_PRODUCT=aether` (ruta `/rest/aether-endpoint-security/aether-mgmt/api/v1`).
