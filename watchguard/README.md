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

## Archivos
| Archivo | Para qué |
|---|---|
| `registrar_api.py` | **Registra la API y la Key** (consola o formulario gráfico), prueba la conexión y lista los grupos |
| `wg_config.py` | Guarda y lee las credenciales de forma segura (archivo 600 fuera del repo o llavero del sistema) |
| `watchguard_monitor.py` | Resumen por grupo, alertas y notificación; lee automáticamente lo registrado |
| `requirements.txt` | Opcional: `keyring` para guardar los secretos en el llavero del sistema |

## 1. Registrar la API (una sola vez, en el equipo que ejecutará el monitor)
```bash
pip install keyring                         # opcional, recomendado
python3 watchguard/registrar_api.py         # consola: la contraseña y la key no se ven al escribir
python3 watchguard/registrar_api.py --gui   # o formulario gráfico
```
El registro pide región, producto, Account ID, Access ID, Password, API Key, grupo por defecto y webhook,
**prueba la conexión** y muestra los grupos disponibles antes de guardar.

Se guarda en `~/.watchguard_monitor/credentials.env` (permisos 600, fuera del repo) o, con `keyring`,
los secretos van al llavero del sistema (Windows Credential Manager / macOS Keychain).
Otra ruta: variable `WG_CONFIG_FILE`. Las variables de entorno `WG_*` tienen prioridad.

Gestión:
```bash
python3 watchguard/registrar_api.py probar    # probar conexión
python3 watchguard/registrar_api.py grupos    # listar grupos
python3 watchguard/registrar_api.py mostrar   # ver config (secretos enmascarados)
python3 watchguard/registrar_api.py borrar    # eliminar credenciales
```

## 2. Ejecutar el monitor
```bash
python3 watchguard/watchguard_monitor.py --list-groups            # grupos y cantidad de equipos
python3 watchguard/watchguard_monitor.py                          # usa el grupo por defecto
python3 watchguard/watchguard_monitor.py -g Peru -g Chile         # uno o varios grupos
python3 watchguard/watchguard_monitor.py --period 7 --min-severity ALTA --json r.json --md r.md
python3 watchguard/watchguard_monitor.py --every 60 --notify      # servicio: cada 60 min, solo alertas nuevas
python3 watchguard/watchguard_monitor.py --mock -g Peru           # prueba sin credenciales
```
Código de salida `2` si hay alertas CRÍTICAS (útil para cron/CI).
Grupo por defecto con varios valores: separarlos con `;` (ej. `Peru;Chile`).

### Programar
Linux (cron, cada hora en el minuto 7):
```
7 * * * * cd /ruta/repo && python3 watchguard/watchguard_monitor.py --only-new --notify >> /var/log/wg_monitor.log 2>&1
```
Windows (Programador de tareas):
```
schtasks /create /sc hourly /tn "WatchGuard Monitor" /tr "python C:\ruta\repo\watchguard\watchguard_monitor.py --only-new --notify"
```

## Endpoints usados (Endpoint Security Management API v1)
| Uso | Endpoint |
|---|---|
| Token | `POST https://{region}/oauth/token` (Basic AccessID:Password, `grant_type=client_credentials&scope=api-access`) |
| Dispositivos | `GET /rest/endpoint-security/management/api/v1/accounts/{accountId}/devices` |
| Estado protección | `GET …/accounts/{accountId}/devicesprotectionstatus` |
| Eventos | `GET …/accounts/{accountId}/securityevents/{type}/export/{period}` (period 1 o 7) |

El grupo se toma del campo `custom_group_folder_path` del dispositivo (ej. `All\Peru\Servidores`).
Producto: por defecto `auto` detecta si la cuenta usa WatchGuard EPDR/EDR/EPP (`/rest/endpoint-security/...`)
o Panda Adaptive Defense 360 / Aether (`/rest/aether-endpoint-security/aether-mgmt/api/v1`) y guarda el detectado.

Valores por defecto de esta instalación: región `usa`, grupo `All\Luna`, producto `auto`.
