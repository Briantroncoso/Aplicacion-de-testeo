#!/usr/bin/env python3
"""
Registro de la API de WatchGuard Cloud (Account ID, Access ID, Password, API Key).

Pide los datos en TU equipo (la contraseña y la API Key no se muestran al escribir),
prueba la conexión contra WatchGuard, lista los grupos de endpoints y guarda todo
de forma segura (archivo con permisos 600 fuera del repo, o llavero del sistema).

Uso:
    python3 registrar_api.py               # registro interactivo en consola
    python3 registrar_api.py --gui         # formulario gráfico (tkinter)
    python3 registrar_api.py probar        # probar conexión con lo registrado
    python3 registrar_api.py grupos        # listar grupos de endpoints
    python3 registrar_api.py mostrar       # ver configuración (secretos enmascarados)
    python3 registrar_api.py borrar        # eliminar credenciales registradas
"""
from __future__ import annotations

import argparse
import getpass
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wg_config as C  # noqa: E402
from watchguard_monitor import REGIONS, WatchGuardAPI, group_of  # noqa: E402

PRODUCTS = {"auto": "Detectar automáticamente (recomendado)",
            "wes": "WatchGuard EPDR / EDR / EPP / Advanced EPDR",
            "aether": "Panda Adaptive Defense / Endpoint Protection (Aether)"}


# --------------------------------------------------------------------------- #
def build_api(cfg) -> WatchGuardAPI:
    return WatchGuardAPI(cfg["WG_ACCOUNT_ID"], cfg["WG_ACCESS_ID"],
                         cfg["WG_ACCESS_PASSWORD"], cfg["WG_API_KEY"],
                         cfg.get("WG_REGION", "usa"), cfg.get("WG_PRODUCT", "auto"))


def test_connection(cfg) -> dict:
    """Devuelve {'ok': bool, 'msg': str, 'groups': Counter}."""
    api = build_api(cfg)
    try:
        api.token()
    except Exception as e:
        return {"ok": False, "msg": f"Falló la autenticación (Access ID/Password o región): {e}",
                "groups": Counter()}
    try:
        devices = api.devices()
    except Exception as e:
        return {"ok": False, "msg": f"Token OK, pero falló la consulta de equipos "
                                    f"(API Key, Account ID o producto): {e}",
                "groups": Counter()}
    groups = Counter(group_of(d) for d in devices)
    cfg["WG_PRODUCT"] = api.product  # guardar el producto detectado
    return {"ok": True, "msg": f"Conexión OK ({PRODUCTS.get(api.product, api.product)}): "
                               f"{len(devices)} equipos en {len(groups)} grupos.",
            "groups": groups, "product": api.product}


def print_groups(groups: Counter):
    if not groups:
        print("  (sin equipos)")
    for g, n in sorted(groups.items()):
        print(f"  {n:>5}  {g}")


# --------------------------------------------------------------------------- #
# Consola
# --------------------------------------------------------------------------- #
def ask(prompt, default="", secret=False, required=True):
    shown = f" [{C.mask(default) if secret else default}]" if default else ""
    while True:
        v = (getpass.getpass if secret else input)(f"{prompt}{shown}: ").strip()
        v = v or default
        if v or not required:
            return v
        print("  Este dato es obligatorio.")


def choose(prompt, options: dict, default):
    print(prompt)
    keys = list(options)
    for i, k in enumerate(keys, 1):
        print(f"  {i}) {k} — {options[k]}")
    while True:
        v = input(f"Opción [{keys.index(default) + 1}]: ").strip()
        if not v:
            return default
        if v.isdigit() and 1 <= int(v) <= len(keys):
            return keys[int(v) - 1]
        if v in options:
            return v


def register_cli():
    cur = C.load_config()
    print("=== Registro de API WatchGuard Cloud ===")
    print("Datos en WatchGuard Cloud: Administración > Acceso administrado (Managed Access).")
    print("Se recomienda un Access ID de SOLO LECTURA. Los secretos no se muestran al escribir.\n")
    cfg = dict(cur)
    cfg["WG_REGION"] = choose("Región de la cuenta:",
                              {k: v for k, v in REGIONS.items()}, cur.get("WG_REGION", "usa"))
    cfg["WG_PRODUCT"] = choose("Producto:", PRODUCTS, cur.get("WG_PRODUCT", "auto"))
    cfg["WG_ACCOUNT_ID"] = ask("Account ID (WGC-x-xxxx o ACC-xxxx)", cur.get("WG_ACCOUNT_ID", ""))
    cfg["WG_ACCESS_ID"] = ask("Access ID", cur.get("WG_ACCESS_ID", ""))
    cfg["WG_ACCESS_PASSWORD"] = ask("Password del Access ID", cur.get("WG_ACCESS_PASSWORD", ""),
                                    secret=True)
    cfg["WG_API_KEY"] = ask("API Key", cur.get("WG_API_KEY", ""), secret=True)

    print("\nProbando conexión…")
    res = test_connection(cfg)
    print(("✔ " if res["ok"] else "✘ ") + res["msg"])
    if res["ok"]:
        print("Grupos encontrados (equipos / ruta):")
        print_groups(res["groups"])
    elif input("¿Guardar de todos modos? (s/N): ").strip().lower() != "s":
        print("No se guardó nada.")
        return 1

    cfg["WG_DEFAULT_GROUP"] = ask("\nGrupo por defecto a monitorear (texto parcial, vacío = todos)",
                                  cur.get("WG_DEFAULT_GROUP", ""), required=False)
    cfg["WG_WEBHOOK_URL"] = ask("Webhook Slack/Teams para alertas (opcional)",
                                cur.get("WG_WEBHOOK_URL", ""), secret=True, required=False)
    use_kr = False
    if C.keyring_available():
        use_kr = input("¿Guardar secretos en el llavero del sistema? (S/n): ").strip().lower() != "n"
    p = C.save_config(cfg, use_keyring=use_kr)
    print(f"\n✔ Registro guardado en {p}" + (" (secretos en el llavero)" if use_kr else
                                              " (permisos 600)"))
    print("Ahora puedes ejecutar:  python3 watchguard_monitor.py")
    return 0


# --------------------------------------------------------------------------- #
# Interfaz gráfica (tkinter)
# --------------------------------------------------------------------------- #
def register_gui():
    import tkinter as tk
    from tkinter import messagebox, ttk

    cur = C.load_config()
    root = tk.Tk()
    root.title("Registro API WatchGuard Cloud")
    root.resizable(False, False)
    frm = ttk.Frame(root, padding=14)
    frm.grid()

    fields = [("Región", "WG_REGION", list(REGIONS), False),
              ("Producto", "WG_PRODUCT", list(PRODUCTS), False),
              ("Account ID", "WG_ACCOUNT_ID", None, False),
              ("Access ID", "WG_ACCESS_ID", None, False),
              ("Password", "WG_ACCESS_PASSWORD", None, True),
              ("API Key", "WG_API_KEY", None, True),
              ("Grupo por defecto", "WG_DEFAULT_GROUP", None, False),
              ("Webhook alertas (opcional)", "WG_WEBHOOK_URL", None, True)]
    vars_ = {}
    for i, (label, key, opts, secret) in enumerate(fields):
        ttk.Label(frm, text=label).grid(row=i, column=0, sticky="w", pady=3)
        v = tk.StringVar(value=cur.get(key, ""))
        vars_[key] = v
        if opts:
            w = ttk.Combobox(frm, textvariable=v, values=opts, state="readonly", width=42)
        else:
            w = ttk.Entry(frm, textvariable=v, width=45, show="•" if secret else "")
        w.grid(row=i, column=1, pady=3)

    use_kr = tk.BooleanVar(value=C.keyring_available())
    ttk.Checkbutton(frm, text="Guardar secretos en el llavero del sistema",
                    variable=use_kr,
                    state="normal" if C.keyring_available() else "disabled"
                    ).grid(row=len(fields), column=0, columnspan=2, sticky="w", pady=6)

    out = tk.Text(frm, width=62, height=10, state="disabled")
    out.grid(row=len(fields) + 2, column=0, columnspan=2, pady=6)

    def write(msg):
        out.configure(state="normal")
        out.delete("1.0", "end")
        out.insert("end", msg)
        out.configure(state="disabled")

    def collect():
        return {k: v.get().strip() for k, v in vars_.items()}

    def do_test():
        cfg = collect()
        if (m := C.missing_required(cfg)):
            messagebox.showwarning("Faltan datos", "Completa: " + ", ".join(m))
            return None
        write("Probando conexión…")
        root.update()
        res = test_connection(cfg)
        txt = ("✔ " if res["ok"] else "✘ ") + res["msg"] + "\n"
        txt += "".join(f"{n:>5}  {g}\n" for g, n in sorted(res["groups"].items()))
        write(txt)
        return res

    def do_save():
        cfg = collect()
        res = do_test()
        if res is None:
            return
        if not res["ok"] and not messagebox.askyesno(
                "Conexión fallida", "La prueba falló. ¿Guardar de todos modos?"):
            return
        if res.get("product"):
            cfg["WG_PRODUCT"] = res["product"]
            vars_["WG_PRODUCT"].set(res["product"])
        try:
            p = C.save_config(cfg, use_keyring=use_kr.get())
        except Exception as e:
            messagebox.showerror("Error", str(e))
            return
        messagebox.showinfo("Guardado", f"Registro guardado en:\n{p}")

    btns = ttk.Frame(frm)
    btns.grid(row=len(fields) + 1, column=0, columnspan=2, pady=4)
    ttk.Button(btns, text="Probar conexión", command=do_test).grid(row=0, column=0, padx=4)
    ttk.Button(btns, text="Guardar", command=do_save).grid(row=0, column=1, padx=4)
    ttk.Button(btns, text="Cerrar", command=root.destroy).grid(row=0, column=2, padx=4)
    root.mainloop()
    return 0


# --------------------------------------------------------------------------- #
def main(argv=None):
    ap = argparse.ArgumentParser(description="Registro de API WatchGuard Cloud")
    ap.add_argument("accion", nargs="?", default="registrar",
                    choices=["registrar", "probar", "grupos", "mostrar", "borrar"])
    ap.add_argument("--gui", action="store_true", help="Usar formulario gráfico")
    a = ap.parse_args(argv)

    if a.accion == "registrar":
        return register_gui() if a.gui else register_cli()

    cfg = C.load_config()
    if a.accion == "mostrar":
        print(f"Archivo: {C.config_path()}")
        for k in C.KEYS:
            v = cfg.get(k, "")
            print(f"  {k:<22} {C.mask(v) if k in C.SECRET_KEYS else (v or '(vacío)')}")
        return 0
    if a.accion == "borrar":
        if input("¿Eliminar las credenciales registradas? (s/N): ").strip().lower() == "s":
            print("Eliminado." if C.delete_config() else "No había registro.")
        return 0
    if (m := C.missing_required(cfg)):
        print("Falta registrar: " + ", ".join(m) + ". Ejecuta: python3 registrar_api.py")
        return 1
    res = test_connection(cfg)
    print(("✔ " if res["ok"] else "✘ ") + res["msg"])
    if a.accion == "grupos" or res["ok"]:
        print_groups(res["groups"])
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
