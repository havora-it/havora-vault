#!/usr/bin/python3
"""E2E-Prüfungen für havora-vault auf dem Testserver (als root).

Spricht den Passwortsafe und Authelia über havora-proxy (HTTPS) an, so wie
ein Bitwarden-Client im Browser: VAULT_ADDR ist die Adresse, mit der
verbunden wird (192.0.2.1 aus dem Namespace "extern", 127.0.0.1 vom Server
selbst), Name und SNI bleiben vault.<domain> bzw. sso.<domain>. Zustand
(Master-Passwörter) liegt in /root/vault-e2e.json, TOTP-Secrets und
AD-Passwörter in /root/identity-e2e.json (identity-e2e.py aus
freehold-identity).

Aufruf: vault-e2e.py <schritt> [optionen], Schritte siehe main().
Ausgaben ohne Passwörter, Tokens und Schlüssel.
"""
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
from pathlib import Path

STATE = Path("/root/vault-e2e.json")
ROOT_PEM = "/root/e2e-acme-root.pem"
ADDR = os.environ.get("VAULT_ADDR", "192.0.2.1")
KDF_ITERATIONS = 600000

spec = importlib.util.spec_from_file_location("identity_e2e", "/root/identity-e2e.py")
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)


def domain():
    return identity.domain()


def host(name):
    return f"{name}.{domain()}"


def state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(**values):
    data = state()
    data.update(values)
    STATE.write_text(json.dumps(data))
    STATE.chmod(0o600)


def fail(text):
    print(f"FEHLER {text}")
    sys.exit(1)


class Connection(http.client.HTTPSConnection):
    """HTTPS zu ADDR mit SNI und Zertifikatsprüfung für den Namen (Wurzel der Test-CA)."""

    def connect(self):
        sock = socket.create_connection((ADDR, 443), timeout=self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Browser:
    """Cookies wie ein Browser (vereinfacht: je Name, für alle Adressen der Domain)."""

    def __init__(self):
        self.cookies = {}
        self.context = ssl.create_default_context(cafile=ROOT_PEM)

    def request(self, method, url, body=None, headers=None):
        u = urllib.parse.urlsplit(url)
        conn = Connection(u.hostname, 443, timeout=60, context=self.context)
        h = {"Accept": "application/json", "User-Agent": "havora-e2e"}
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and not isinstance(body, (bytes, str)):
            body = json.dumps(body)
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        conn.request(method, u.path + (("?" + u.query) if u.query else ""), body=body, headers=h)
        response = conn.getresponse()
        data = response.read()
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                key, _, rest = value.partition("=")
                self.cookies[key] = rest.split(";", 1)[0]
        return response.status, {k.lower(): v for k, v in response.getheaders()}, data

    def json(self, method, url, body=None, expect=200, headers=None):
        status, _, data = self.request(method, url, body, headers)
        if status != expect:
            fail(f"{method} {url.split('?')[0]}: HTTP {status} {data[:300]!r}")
        return json.loads(data or b"{}")


# --- Authelia über den Proxy -------------------------------------------------

def authelia_login(browser, user):
    """Passwort und TOTP an sso.<domain> (Code aus dem TOTP-Secret von identity-e2e.py)."""
    sso = f"https://{host('sso')}"
    password = identity.state()["users"][user]
    answer = browser.json("POST", f"{sso}/api/firstfactor",
                          {"username": user, "password": password, "keepMeLoggedIn": False})
    if answer.get("status") != "OK":
        fail(f"Authelia, erster Faktor: {answer}")
    answer = browser.json("POST", f"{sso}/api/secondfactor/totp",
                          {"token": identity.fresh_totp(identity.state()[f"totp_{user}"])})
    if answer.get("status") != "OK":
        fail(f"Authelia, TOTP: {answer}")
    level = browser.json("GET", f"{sso}/api/state")["data"]["authentication_level"]
    if level != 2:
        fail(f"Authelia: Stufe {level} nach TOTP, erwartet 2")


def follow_authelia(browser, location):
    """Autorisierung bei Authelia bis zur Rückleitung an den Passwortsafe; Zustimmung beim ersten Mal."""
    sso = f"https://{host('sso')}"
    consent = False
    for _ in range(5):
        if not location.startswith(sso):
            return location, consent
        u = urllib.parse.urlsplit(location)
        if u.path.endswith("/consent/openid") or "/consent" in u.path:
            flow = urllib.parse.parse_qs(u.query)["flow_id"][0]
            browser.json("GET", f"{sso}/api/oidc/consent?flow_id={flow}")
            answer = browser.json("POST", f"{sso}/api/oidc/consent",
                                  {"flow_id": flow, "client_id": "vault", "consent": True, "pre_configure": True})
            location = answer["data"]["redirect_uri"]
            consent = True
            continue
        status, headers, data = browser.request("GET", location)
        if status not in (302, 303):
            fail(f"Authelia {u.path}: HTTP {status} {data[:200]!r}")
        location = headers["location"]
        if location.startswith("/"):
            location = sso + location
    fail(f"keine Rückleitung von Authelia: {location[:200]}")


# --- Kryptografie wie ein Bitwarden-Client ------------------------------------

def hkdf_expand(prk, info, length=32):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def master_keys(email, password):
    master = hashlib.pbkdf2_hmac("sha256", password.encode(), email.lower().encode(), KDF_ITERATIONS, 32)
    password_hash = base64.b64encode(hashlib.pbkdf2_hmac("sha256", master, password.encode(), 1, 32)).decode()
    return password_hash, hkdf_expand(master, b"enc"), hkdf_expand(master, b"mac")


def aes(mode, key, iv, data):
    with tempfile.NamedTemporaryFile() as f:
        f.write(data)
        f.flush()
        args = ["openssl", "enc", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex(), "-in", f.name]
        if mode == "d":
            args.append("-d")
        return subprocess.run(args, capture_output=True, check=True).stdout


def enc_string(enc_key, mac_key, data):
    """EncString Typ 2: AES-256-CBC, HMAC-SHA256 über IV und Chiffrat."""
    iv = secrets.token_bytes(16)
    ct = aes("e", enc_key, iv, data)
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()
    return "2." + "|".join(base64.b64encode(x).decode() for x in (iv, ct, mac))


def dec_string(enc_key, mac_key, value):
    kind, _, rest = value.partition(".")
    iv, ct, mac = (base64.b64decode(x) for x in rest.split("|"))
    if kind != "2" or not hmac.compare_digest(hmac.new(mac_key, iv + ct, hashlib.sha256).digest(), mac):
        return None
    return aes("d", enc_key, iv, ct)


def rsa_keys():
    pem = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                         capture_output=True, check=True).stdout
    private = subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], input=pem,
                             capture_output=True, check=True).stdout
    public = subprocess.run(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem,
                            capture_output=True, check=True).stdout
    return private, public


# --- Anmeldung am Passwortsafe -----------------------------------------------

def sso_login(user):
    """SSO wie die Web-Oberfläche: authorize → Authelia → oidc-signin → Token. Gibt die Token-Antwort zurück."""
    vault = f"https://{host('vault')}"
    browser = Browser()
    authelia_login(browser, user)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    client_state = secrets.token_urlsafe(16)
    redirect = f"{vault}/sso-connector.html"
    query = urllib.parse.urlencode({
        "client_id": "web", "redirect_uri": redirect, "response_type": "code", "response_mode": "query",
        "scope": "api offline_access", "state": client_state, "code_challenge": challenge,
        "code_challenge_method": "S256", "domain_hint": "", "ssoToken": ""})
    status, headers, data = browser.request("GET", f"{vault}/identity/connect/authorize?{query}")
    location = headers.get("location", "")
    if status not in (302, 303, 307) or not location.startswith(f"https://{host('sso')}/"):
        fail(f"authorize: HTTP {status} {location[:200]} {data[:200]!r}")
    if "VW_SSO_BINDING" not in browser.cookies:
        fail("authorize: Cookie VW_SSO_BINDING fehlt")
    location, consent = follow_authelia(browser, location)
    if not location.startswith(f"{vault}/identity/connect/oidc-signin?"):
        fail(f"Rückleitung von Authelia: {location[:200]}")
    status, headers, data = browser.request("GET", location)
    location = headers.get("location", "")
    if status not in (302, 303, 307) or not location.startswith(redirect + "?"):
        fail(f"oidc-signin: HTTP {status} {location[:200]} {data[:200]!r}")
    params = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
    if params.get("state") != [client_state] or "code" not in params:
        fail(f"sso-connector: falscher state bzw. ohne code ({sorted(params)})")
    device = state().get(f"device_{user}") or str(uuid.uuid4())
    save(**{f"device_{user}": device})
    form = {"grant_type": "authorization_code", "code": params["code"][0], "code_verifier": verifier,
            "redirect_uri": redirect, "client_id": "web", "scope": "api offline_access",
            "device_identifier": device, "device_name": "havora-e2e", "device_type": "9"}
    tokens = browser.json("POST", f"{vault}/identity/connect/token", urllib.parse.urlencode(form),
                          headers={"Content-Type": "application/x-www-form-urlencoded", "Device-Type": "9"})
    if "access_token" not in tokens:
        fail(f"Token-Antwort ohne access_token: {sorted(tokens)}")
    return browser, tokens, consent


def profile(browser, tokens):
    return browser.json("GET", f"https://{host('vault')}/api/accounts/profile",
                        headers={"Authorization": f"Bearer {tokens['access_token']}"})


def step_sso(user="e2e-bert"):
    """Erste Anmeldung per SSO: Konto entsteht, Master-Passwort festlegen (Schlüssel wie ein Client)."""
    email = f"{user}@{domain()}"
    browser, tokens, consent = sso_login(user)
    print(f"OK {user}: SSO über Authelia (Passwort + TOTP){', Zustimmung erteilt' if consent else ''}, Token erhalten")
    options = tokens.get("UserDecryptionOptions") or {}
    if options.get("HasMasterPassword"):
        fail(f"{user}: neues Konto hat schon ein Master-Passwort")
    me = profile(browser, tokens)
    if me.get("email") != email:
        fail(f"Profil: {me.get('email')}, erwartet {email}")
    print(f"OK Konto {email} bei der ersten SSO-Anmeldung angelegt (ohne Master-Passwort)")
    password = "E2e-Tresor-" + secrets.token_urlsafe(12)
    password_hash, enc_key, mac_key = master_keys(email, password)
    user_key = secrets.token_bytes(64)
    private, public = rsa_keys()
    body = {"masterPasswordHash": password_hash, "masterPasswordHint": None,
            "key": enc_string(enc_key, mac_key, user_key),
            "keys": {"publicKey": base64.b64encode(public).decode(),
                     "encryptedPrivateKey": enc_string(user_key[:32], user_key[32:], private)},
            "kdf": 0, "kdfIterations": KDF_ITERATIONS, "orgIdentifier": ""}
    status, _, data = browser.request("POST", f"https://{host('vault')}/api/accounts/set-password", body,
                                      {"Authorization": f"Bearer {tokens['access_token']}"})
    if status != 200:
        fail(f"set-password: HTTP {status} {data[:300]!r}")
    save(**{f"master_{user}": password})
    print("OK Master-Passwort festgelegt (PBKDF2 600000, Schlüssel und RSA-Paar verschlüsselt)")
    # Zu kurzes Master-Passwort: die Richtlinie aus der Antwortdatei
    policy = tokens.get("MasterPasswordPolicy") or {}
    if policy.get("minLength", policy.get("MinLength", 0)) < 12:
        fail(f"Master-Passwort-Richtlinie fehlt bzw. zu schwach: {policy}")
    print(f"OK Master-Passwort-Richtlinie: mindestens {policy.get('minLength', policy.get('MinLength'))} Zeichen")


def step_sso_again(user="e2e-bert"):
    """Erneute Anmeldung per SSO: Schlüssel nur mit dem Master-Passwort zu öffnen."""
    email = f"{user}@{domain()}"
    browser, tokens, consent = sso_login(user)
    if consent:
        fail("Zustimmung erneut verlangt (pre-configured, ein Jahr)")
    options = tokens.get("UserDecryptionOptions") or {}
    if not options.get("HasMasterPassword") or "Key" not in tokens:
        fail(f"Anmeldung ohne Master-Passwort bzw. Schlüssel: {options}")
    _, enc_key, mac_key = master_keys(email, state()[f"master_{user}"])
    user_key = dec_string(enc_key, mac_key, tokens["Key"])
    if not user_key or len(user_key) != 64:
        fail("Schlüssel lässt sich mit dem Master-Passwort nicht öffnen")
    _, wrong_enc, wrong_mac = master_keys(email, "Falsches-Passwort-123")  # gitleaks:allow (absichtlich falsch)
    if dec_string(wrong_enc, wrong_mac, tokens["Key"]) is not None:
        fail("Schlüssel öffnet sich mit falschem Master-Passwort")
    private = dec_string(user_key[:32], user_key[32:], tokens["PrivateKey"])
    if not private:
        fail("privater Schlüssel nicht zu entschlüsseln")
    print(f"OK {user}: SSO ohne erneute Zustimmung, Tresor-Schlüssel mit dem Master-Passwort geöffnet, "
          "mit falschem nicht")
    me = profile(browser, tokens)
    print(f"OK Profil {me['email']} (SSO verknüpft, Konto seit {me.get('creationDate', '?')[:10]})")


def step_signup():
    """Selbstregistrierung und Anmeldung ohne SSO abgewiesen."""
    vault = f"https://{host('vault')}"
    browser = Browser()
    email = f"fremd-{secrets.token_hex(4)}@example.net"
    status, _, data = browser.request("POST", f"{vault}/identity/accounts/register/send-verification-email",
                                      {"email": email, "name": "Fremd"})
    if status == 200 or b"Registration not allowed" not in data:
        fail(f"Registrierung: HTTP {status} {data[:200]!r}")
    print(f"OK Registrierung abgewiesen (HTTP {status}: Registration not allowed)")
    form = {"grant_type": "password", "username": f"e2e-bert@{domain()}", "password": "egal", "scope": "api offline_access",
            "client_id": "web", "device_identifier": str(uuid.uuid4()), "device_name": "havora-e2e", "device_type": "9"}
    status, _, data = browser.request("POST", f"{vault}/identity/connect/token", urllib.parse.urlencode(form),
                                      {"Content-Type": "application/x-www-form-urlencoded"})
    if status == 200 or b"SSO sign-in is required" not in data:
        fail(f"Anmeldung mit Passwort: HTTP {status} {data[:200]!r}")
    print(f"OK Anmeldung ohne SSO abgewiesen (HTTP {status}: SSO sign-in is required)")
    status, _, data = browser.request("GET", f"{vault}/", headers={"Accept": "text/html"})
    if status != 200 or b"<html" not in data.lower():
        fail(f"Web-Oberfläche: HTTP {status}")
    print("OK Web-Oberfläche öffentlich erreichbar")


def step_admin_extern():
    browser = Browser()
    for path in ("/admin", "/admin/", "/admin/users/overview"):
        status, _, data = browser.request("GET", f"https://{host('vault')}{path}")
        if status != 403:
            fail(f"{path} von außen: HTTP {status}, erwartet 403")
    status, _, data = browser.request("GET", f"https://{host('vault')}/admin", headers={"Accept": "text/html"})
    if b"Kein Zugriff" not in data:
        fail("403 ohne Fehlerseite von havora-proxy")
    status, _, _ = browser.request("GET", f"https://{host('vault')}/alive")
    if status != 200:
        fail(f"/alive von außen: HTTP {status}")
    print("OK /admin von außen 403 (Fehlerseite von havora-proxy), übrige Pfade öffentlich")


def step_admin_intern():
    """Admin-Seite vom Server selbst: falscher Token abgewiesen, richtiger angenommen, Test-Mail über das Relay."""
    vault = f"https://{host('vault')}"
    token = Path("/var/lib/havora/secrets/vault_admin_token").read_text().strip()
    browser = Browser()
    status, _, data = browser.request("GET", f"{vault}/admin", headers={"Accept": "text/html"})
    if status != 200 or b"<html" not in data.lower():
        fail(f"/admin intern: HTTP {status}")
    status, _, _ = browser.request("POST", f"{vault}/admin", urllib.parse.urlencode({"token": "falsch"}),
                                   {"Content-Type": "application/x-www-form-urlencoded"})
    if "VW_ADMIN" in browser.cookies:
        fail("falscher Admin-Token angenommen")
    print(f"OK /admin intern erreichbar, falscher Token abgewiesen (HTTP {status})")
    status, headers, _ = browser.request("POST", f"{vault}/admin", urllib.parse.urlencode({"token": token}),
                                         {"Content-Type": "application/x-www-form-urlencoded"})
    if "VW_ADMIN" not in browser.cookies:
        fail(f"Admin-Token (argon2id-Hash) nicht angenommen: HTTP {status}")
    users = browser.json("GET", f"{vault}/admin/users")
    emails = sorted(u["email"] for u in users)
    print(f"OK Anmeldung mit dem Token aus vault_admin_token; Nutzer: {', '.join(emails)}")
    last = max((p.name for p in identity.SINK.glob("*.eml")), default="")
    to = f"admin.test@{domain()}"
    status, _, data = browser.request("POST", f"{vault}/admin/test/smtp", {"email": to})
    if status != 200:
        fail(f"Test-Mail: HTTP {status} {data[:200]!r}")
    deadline = time.time() + 30
    while time.time() < deadline:
        new = [p for p in sorted(identity.SINK.glob("*.eml")) if p.name > last]
        for p in new:
            text = p.read_text(errors="replace")
            if to in text and "Passwortsafe" in text:
                sender = next((line for line in text.splitlines() if line.lower().startswith("from:")), "")
                print(f"OK Test-Mail über das Relay angekommen ({sender.strip()})")
                return
        time.sleep(1)
    fail("Test-Mail nicht im Test-SMTP angekommen")


def main():
    steps = {"sso": step_sso, "sso-again": step_sso_again, "signup": step_signup,
             "admin-extern": step_admin_extern, "admin-intern": step_admin_intern}
    steps[sys.argv[1]](*sys.argv[2:])


if __name__ == "__main__":
    main()
