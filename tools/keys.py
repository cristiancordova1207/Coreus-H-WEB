r"""Gestor de keys de Coreus (usa la clave de admin de .license_admin_key, que no se sube a GitHub).
  python tools/keys.py crear hwid day 5 "nota"      planes: day | week | month | lifetime
  python tools/keys.py lista
  python tools/keys.py revocar XXXXX                 (Ãºltimos 5 caracteres de la key)
  python tools/keys.py activar XXXXX
  python tools/keys.py resetpc XXXXX                 (deja usar la key en otro PC)
  python tools/keys.py eventos
  python tools/keys.py build hwid "ruta\al\programa.exe"   (registra un .exe oficial nuevo)
"""
import datetime, hashlib, json, os, sys, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = open(os.path.join(ROOT, ".license_admin_key")).read().strip()

def call(body):
    req = urllib.request.Request("https://coreus-shop.pages.dev/api/license/admin", json.dumps(body).encode(),
                                 {"content-type": "application/json", "authorization": "Bearer " + ADMIN, "user-agent": "CoreusAdmin/1.0"})
    try: return json.loads(urllib.request.urlopen(req, timeout=20).read())
    except urllib.error.HTTPError as e: return json.loads(e.read() or b"{}")

def when(ms): return datetime.datetime.fromtimestamp(ms / 1000).strftime("%d/%m/%Y %H:%M") if ms else "-"

a = sys.argv[1:] or ["ayuda"]
if a[0] == "crear":
    r = call({"op": "create", "product": a[1], "plan": a[2], "count": int(a[3]) if len(a) > 3 else 1, "note": a[4] if len(a) > 4 else ""})
    print("\n".join(r.get("keys", [])) or r)
elif a[0] == "lista":
    for k in call({"op": "list"}).get("keys", []):
        print(f"â€¦{k['hint']}  {k['product']:<9} {k['plan']:<9} {k['status']:<8} PC:{'sÃ­' if k['bound'] else 'no'}  activada {when(k['activated'])}  caduca {when(k['expires']) if k['plan'] != 'lifetime' else 'nunca'}  usos {k['uses']}  {k['note'] or ''}")
elif a[0] in ("revocar", "activar", "resetpc"):
    print(call({"op": {"revocar": "revoke", "activar": "unrevoke", "resetpc": "reset_hwid"}[a[0]], "hint": a[1]}))
elif a[0] == "eventos":
    for e in call({"op": "events"}).get("events", []):
        print(when(e["ts"]), e["kind"], e["detail"], e["ip"])
elif a[0] == "build":
    sha = hashlib.sha256(open(a[2], "rb").read()).hexdigest()
    print(call({"op": "addbuild", "product": a[1], "sha": sha}), sha)
else:
    print(__doc__)
