"""Modul vault: Vertrag, Schema, Templates und Quadlet.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals und
Filter), aber ohne dessen Paket: Die CI darf das private freehold-core nicht
lesen. Gegen das echte havora-core rendert tests/render.py (lokal).
"""
import configparser
import copy
import hashlib
import ipaddress
import json
import re
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
FACTS = {"service_ip": "10.91.0.210", "wireguard_ip": "10.77.0.1"}
SMTP = {"host": "smtp.example.net", "encryption": "starttls", "username": "sso@muster.de",
        "password": "secret:smtp_password", "sender": "Anmeldung <sso@muster.de>"}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24", "fd00:1::/64"]},
    "identity": {"authelia": {"smtp": SMTP}},
    "proxy": {},
    "crowdsec": {},
    "vault": {"password_login": False, "log_level": "info"},
}
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=10s", "MemoryHigh=",
         "MemoryMax=", "HealthCmd=")


def argon2id(value):
    from argon2.low_level import Type, hash_secret
    salt = hashlib.sha256(b"havora-argon2:" + value.encode()).digest()[:16]
    return hash_secret(value.encode(), salt, time_cost=3, memory_cost=65540, parallelism=4, hash_len=32,
                       type=Type.ID).decode()


def split_sender(text):
    """Wie havora.render.split_sender (havora-core 0.10.3)."""
    match = re.fullmatch(r'\s*"?(.*?)"?\s*<([^<>]+)>\s*', text)
    return (match.group(1).strip(), match.group(2).strip()) if match else ("", text.strip())


def smtp_helper(config, module="vault"):
    """Nachbau von smtp() aus havora-core 0.10.3 (Renderer._smtp)."""
    def smtp(override=None, fallback=None, name=None):
        shared = config.get("smtp")
        relay, source = ((override, "override") if override else (shared, "smtp") if shared
                         else (fallback, "fallback") if fallback else (None, None))
        if relay is None:
            return None
        encryption = relay.get("encryption", "starttls")
        if source == "smtp" and module in relay.get("senders", {}):
            sender_name, address = split_sender(relay["senders"][module])
        else:
            sender_name, address = split_sender(relay.get("sender") or f"noreply@{config['domain']['primary']}")
            if name and source != "override":
                sender_name = name
        password = relay.get("password")
        return {"source": source, "host": relay["host"],
                "port": relay.get("port") or {"starttls": 587, "tls": 465, "none": 25}[encryption],
                "encryption": encryption, "username": relay.get("username"),
                "password": f"geheim-{password[7:]}" if password else None,
                "sender": f"{sender_name} <{address}>" if sender_name else address,
                "sender_name": sender_name, "sender_address": address}
    return smtp


def env(directory, config):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["ip"] = lambda v: str(ipaddress.ip_interface(v).ip)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.filters["argon2id"] = argon2id
    e.globals.update(config=config, facts=FACTS, module=META, home="/srv/hv/vault", hostname=hostname,
                     secret=lambda name: f"geheim-{name}", oidc_clients=[], ldap_accounts=[],
                     smtp=smtp_helper(config))
    return e


def render(name, config=None, quadlet=False):
    return env(MODULE / ("quadlet" if quadlet else "templates"), config or CONFIG).get_template(name).render()


def condition(text, config):
    return bool(env(MODULE, config).compile_expression(text)())


def environment(config=None):
    """vaultwarden.env als dict; prüft das Format von podman --env-file."""
    values = {}
    for line in render("vaultwarden.env.j2", config).splitlines():
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        assert sep and re.fullmatch(r"[A-Z][A-Z0-9_]*", key), line
        assert key not in values, f"{key} doppelt"
        assert value == value.strip() and not value.startswith(('"', "'")), line
        values[key] = value
    return values


def configured(**vault):
    config = copy.deepcopy(CONFIG)
    config["vault"].update(vault)
    return config


def test_module_contract():
    assert META["name"] == "vault" and META["package"] == "havora-vault" and META["tier"] == "base"
    assert META["user"] == "hv-vault"
    assert META["requires"] == ["host", "identity", "proxy"]
    assert META["hostnames"] == ["vault"]
    datasets = {d["name"]: d.get("properties", {}) for d in META["datasets"]}
    assert datasets == {"vault": {}, "vault/data": {"recordsize": "16K"}, "vault/files": {"recordsize": "1M"}}
    assert META["secrets"] == [{"name": "vault_admin_token", "type": "token"}]
    assert META["healthchecks"] == ["havora-vault-vaultwarden"]
    for entry in META["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file(), entry["template"]
    assert {e["template"] for e in META["files"]} == {p.name for p in (MODULE / "templates").iterdir()}
    assert [q["file"] for q in META["quadlets"]] == ["havora-vault-vaultwarden.container"]
    assert {p.name for p in (MODULE / "quadlet").iterdir()} == {"havora-vault-vaultwarden.container"}


def test_module_yaml_against_core_schema_shape():
    """Felder wie in schema/module.schema.json von havora-core 0.10 (ohne das private Repo)."""
    allowed = {"name", "package", "tier", "user", "subids", "datasets", "requires", "publish", "hostnames",
               "oidc_clients", "databases", "secrets", "healthchecks", "notices", "files", "quadlets", "enable", "status_checks"}
    assert set(META) <= allowed
    for notice in META["notices"]:
        assert set(notice) == {"when", "path", "message"} and re.fullmatch(r"[a-z0-9_/-]+", notice["path"])
    for entry in META["files"]:
        assert set(entry) <= {"template", "dest", "mode", "owner", "when", "reload", "check", "daemon_reload",
                              "restart"}


def test_oidc_client():
    (client,) = META["oidc_clients"]
    assert client["id"] == "vault"
    assert client["redirect_uris"] == ["https://{{ hostname('vault') }}/identity/connect/oidc-signin"]
    assert client["scopes"] == ["openid", "profile", "email"]
    redirect = env(MODULE, CONFIG).from_string(client["redirect_uris"][0]).render()
    assert redirect == "https://vault.muster.de/identity/connect/oidc-signin"


def test_files_permissions():
    files = {e["template"]: e for e in META["files"]}
    e = files["vaultwarden.env.j2"]
    assert e["mode"] == "0600" and e["owner"] == "hv-vault" and e["dest"] == "{{ home }}/vaultwarden.env"
    assert e["reload"] == ["havora-vault-vaultwarden.service"] and e["restart"] is True
    p = files["proxy.caddy.j2"]
    assert p["dest"] == "/etc/havora/proxy.d/vault.caddy"
    assert p["check"] == ["/usr/sbin/havora-proxy", "check"] and p["reload"] == ["havora-proxy-reload.service"]
    a = files["acquis.yaml.j2"]
    assert a["dest"] == "/etc/crowdsec/acquis.d/havora-vault.yaml"
    assert condition(a["when"], CONFIG)
    without = copy.deepcopy(CONFIG)
    del without["crowdsec"]
    assert not condition(a["when"], without)


def quadlet():
    text = render("havora-vault-vaultwarden.container", quadlet=True)
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return parser, text


def test_quadlet_rules():
    q, text = quadlet()
    c, s = q["Container"], q["Service"]
    for rule in RULES:
        assert rule in text, f"{rule} fehlt"
    assert c["ContainerName"] == "havora-vault-vaultwarden"
    assert re.fullmatch(r"registry\.havora-it\.de/havora-vault/vaultwarden:\d+\.\d+", c["Image"])
    assert s["MemoryMax"] == "256M" and s["RestartSec"] == "10s"
    assert c["AutoUpdate"] == "registry" and c["LogDriver"] == "journald" and c["LogOpt"] == "tag=vaultwarden"
    assert c["ReadOnly"] == "true" and c["DropCapability"] == "all" and c["NoNewPrivileges"] == "true"
    assert c["EnvironmentFile"] == "%h/vaultwarden.env"
    assert "geheim-" not in text, "Quadlets sind für alle lesbar"
    # PublishPort nur auf 127.0.0.1 (CI-Lint in freehold-ci)
    ports = re.findall(r"^PublishPort=(.*)$", text, re.MULTILINE)
    assert ports == ["127.0.0.1:8222:8080/tcp"]
    assert "8080" in c["HealthCmd"] and "/alive" in c["HealthCmd"]


def test_quadlet_reaches_sso_over_host_loopback():
    _, text = quadlet()
    assert "Network=pasta:--map-host-loopback,169.254.1.3\n" in text
    assert "AddHost=sso.muster.de:169.254.1.3\n" in text
    config = copy.deepcopy(CONFIG)
    config["domain"]["hostnames"] = {"sso": "login"}
    assert "AddHost=login.muster.de:169.254.1.3\n" in render("havora-vault-vaultwarden.container", config,
                                                             quadlet=True)
    assert "Volume=/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro" in text


def test_environment_sso_and_signups():
    e = environment()
    assert e["DOMAIN"] == "https://vault.muster.de"
    assert e["SIGNUPS_ALLOWED"] == "false" and e["PASSWORD_HINTS_ALLOWED"] == "false"
    assert e["SSO_ENABLED"] == "true" and e["SSO_ONLY"] == "true"
    assert e["SSO_AUTHORITY"] == "https://sso.muster.de"
    assert e["SSO_CLIENT_ID"] == "vault" and e["SSO_CLIENT_SECRET"] == "geheim-oidc_vault"
    assert e["SSO_PKCE"] == "true" and e["SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION"] == "false"
    assert "SIGNUPS_DOMAINS_WHITELIST" not in e, "überginge SIGNUPS_ALLOWED"
    policy = json.loads(e["SSO_MASTER_PASSWORD_POLICY"])
    assert policy["minLength"] >= 12
    assert e["IP_HEADER"] == "X-Forwarded-For"
    assert e["ROCKET_PORT"] == "8080"
    assert e["LOG_TIMESTAMP_FORMAT"].endswith("%z")
    assert environment(configured(password_login=True))["SSO_ONLY"] == "false"


def test_environment_hostname_override():
    config = copy.deepcopy(CONFIG)
    config["domain"]["hostnames"] = {"vault": "tresor", "sso": "login"}
    e = environment(config)
    assert e["DOMAIN"] == "https://tresor.muster.de" and e["SSO_AUTHORITY"] == "https://login.muster.de"


def test_admin_token_argon2id():
    argon2 = pytest.importorskip("argon2")
    token = environment()["ADMIN_TOKEN"]
    assert token.startswith("$argon2id$v=19$m=65540,t=3,p=4$")
    assert argon2.PasswordHasher().verify(token, "geheim-vault_admin_token")


def test_smtp_inherited_from_authelia():
    e = environment()
    assert e["SMTP_HOST"] == "smtp.example.net" and e["SMTP_PORT"] == "587"
    assert e["SMTP_SECURITY"] == "starttls"
    assert e["SMTP_FROM"] == "sso@muster.de" and e["SMTP_FROM_NAME"] == "Passwortsafe"
    assert e["SMTP_USERNAME"] == "sso@muster.de" and e["SMTP_PASSWORD"] == "geheim-smtp_password"


@pytest.mark.parametrize("encryption, security, port", [("starttls", "starttls", "587"), ("tls", "force_tls", "465"),
                                                         ("none", "off", "25")])
def test_smtp_own(encryption, security, port):
    smtp = {"host": "relay.example.net", "encryption": encryption, "sender": "\"Tresor Muster\" <vault@muster.de>"}
    e = environment(configured(smtp=smtp))
    assert e["SMTP_HOST"] == "relay.example.net" and e["SMTP_SECURITY"] == security and e["SMTP_PORT"] == port
    assert e["SMTP_FROM"] == "vault@muster.de" and e["SMTP_FROM_NAME"] == "Tresor Muster"
    assert "SMTP_USERNAME" not in e and "SMTP_PASSWORD" not in e
    e = environment(configured(smtp=dict(smtp, port=2525, sender="vault@muster.de")))
    assert e["SMTP_PORT"] == "2525" and e["SMTP_FROM"] == "vault@muster.de" and e["SMTP_FROM_NAME"] == "Passwortsafe"


SHARED = {"host": "relay.example.net", "encryption": "tls", "username": "havora",
          "password": "secret:relay_password", "sender": "Kanzlei <noreply@muster.de>"}


def shared(**smtp):
    config = copy.deepcopy(CONFIG)
    del config["identity"]["authelia"]["smtp"]
    config["smtp"] = dict(SHARED, **smtp)
    return config


def test_smtp_shared():
    """Gemeinsamer Abschnitt smtp (havora-core 0.10.3): Name Passwortsafe, Adresse aus sender."""
    e = environment(shared())
    assert e["SMTP_HOST"] == "relay.example.net" and e["SMTP_PORT"] == "465" and e["SMTP_SECURITY"] == "force_tls"
    assert e["SMTP_FROM"] == "noreply@muster.de" and e["SMTP_FROM_NAME"] == "Passwortsafe"
    assert e["SMTP_USERNAME"] == "havora" and e["SMTP_PASSWORD"] == "geheim-relay_password"
    e = environment(shared(senders={"vault": "Tresor <vault@muster.de>", "identity": "Login <sso@muster.de>"}))
    assert e["SMTP_FROM"] == "vault@muster.de" and e["SMTP_FROM_NAME"] == "Tresor"
    # gemeinsamer Abschnitt vor identity.authelia.smtp
    config = shared()
    config["identity"]["authelia"]["smtp"] = SMTP
    assert environment(config)["SMTP_HOST"] == "relay.example.net"
    # vault.smtp (veraltet) vor dem gemeinsamen
    config["vault"]["smtp"] = {"host": "alt.example.net", "encryption": "none", "sender": "vault@muster.de"}
    assert environment(config)["SMTP_HOST"] == "alt.example.net"


def test_smtp_rejects_line_breaks():
    smtp = {"host": "relay.example.net", "encryption": "none", "sender": "vault@muster.de", "username": "a\nSSO_ONLY=false"}
    with pytest.raises(jinja2.UndefinedError):
        environment(configured(smtp=smtp))


def test_without_relay_and_notices():
    config = copy.deepcopy(CONFIG)
    del config["identity"]["authelia"]["smtp"]
    assert not any(k.startswith("SMTP_") for k in environment(config))
    notices = {n["path"]: n for n in META["notices"]}
    assert set(notices) == {"smtp", "vault/smtp", "vault/password_login"}
    missing = notices["smtp"]["when"]
    assert condition(missing, config)
    assert not condition(missing, CONFIG)        # identity.authelia.smtp (veraltet)
    assert not condition(missing, shared())
    assert not condition(missing, configured(smtp={"host": "x", "sender": "a@b.de", "encryption": "none"}) | {
        "identity": {"authelia": {}}})
    # vault.smtp ist veraltet: Warnung, solange es steht
    old = notices["vault/smtp"]
    assert "veraltet" in old["message"] and old.get("level", "warning") == "warning"
    assert condition(old["when"], configured(smtp={"host": "x", "sender": "a@b.de"}))
    assert not condition(old["when"], CONFIG) and not condition(old["when"], shared())
    assert condition(notices["vault/password_login"]["when"], configured(password_login=True))
    assert not condition(notices["vault/password_login"]["when"], CONFIG)


def test_proxy_route():
    route = render("proxy.caddy.j2")
    assert route.startswith("# Von havora verwaltet")
    assert "vault.muster.de {\n\timport havora-public\n" in route
    assert "@vault_admin path /admin /admin/*" in route
    assert ("@vault_external not remote_ip 10.77.0.0/24 192.168.10.0/24 fd00:1::/64 127.0.0.0/8 ::1\n"
            in route)
    assert 'error @vault_external "nur intern erreichbar" 403' in route
    assert route.count("reverse_proxy 127.0.0.1:8222") == 2
    # Klammern ausgeglichen (Caddyfile)
    assert route.count("{") == route.count("}")


def test_acquis_and_hub():
    acquis = yaml.safe_load(render("acquis.yaml.j2"))
    assert acquis == {"source": "journalctl", "journalctl_filter": ["CONTAINER_NAME=havora-vault-vaultwarden"],
                      "labels": {"type": "syslog"}}
    lines = [line for line in (MODULE / "crowdsec" / "hub.txt").read_text().splitlines()
             if line and not line.startswith("#")]
    assert lines == ["collections Dominic-Wagner/vaultwarden"]


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    validator = jsonschema.Draft202012Validator(SCHEMA["properties"]["vault"])
    good = {"password_login": True, "log_level": "warn",
            "smtp": {"host": "smtp.example.net", "port": 465, "encryption": "tls", "username": "u",
                     "password": "secret:vault_smtp", "sender": "Passwortsafe <vault@muster.de>"}}
    assert not list(validator.iter_errors(good))
    assert not list(validator.iter_errors({}))
    for bad in ({"password_login": "ja"}, {"smtp": {"host": "x"}},
                {"smtp": {"host": "x", "sender": "a@b.de", "password": "klartext"}},
                {"smtp": {"host": "x y", "sender": "a@b.de"}}, {"signups": True}, {"log_level": "trace"}):
        assert list(validator.iter_errors(bad)), bad


def test_package_install_paths():
    install = (ROOT / "debian" / "havora-vault.install").read_text().split()
    assert install == ["module/*", "usr/share/havora/modules/vault"]
    control = (ROOT / "debian" / "control").read_text()
    assert "python3-argon2" in control and "havora-core (>= 0.10.3)" in control


# --- havora status (module.yaml: status_checks) -------------------------------

STATUS = MODULE / "bin" / "status"


def run_status(tmp_path, env_text="SSO_ENABLED=true\nSSO_ONLY=true\n", config=None, unit="active", alive=True):
    import http.server
    import os
    import subprocess
    import threading
    home = tmp_path / "home"
    (home / "data").mkdir(parents=True)
    if env_text is not None:
        (home / "vaultwarden.env").write_text(env_text)
    if config is not None:
        (home / "data" / "config.json").write_text(config if isinstance(config, str) else json.dumps(config))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path == "/alive" else 404)
            self.end_headers()
            self.wfile.write(b'"2026-10-30T12:00:00Z"')

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    if alive:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    else:
        server.server_close()
    try:
        env = dict(os.environ, HAVORA_HOME=str(home), HAVORA_MODULE="vault",
                   HAVORA_VAULT_URL=f"http://127.0.0.1:{port}", HAVORA_VAULT_UNIT_STATE=unit)
        done = subprocess.run([str(STATUS)], capture_output=True, text=True, env=env, timeout=30)
    finally:
        if alive:
            server.shutdown()
            server.server_close()
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    # Format von havora-core (MODULE_LINE): <zustand> "<name>" <metriken> <text>
    assert len(lines) == 2
    for text in lines:
        assert re.match(r'^[0-3] "[^"]+" - \S', text), text
    return {re.match(r'^\d "([^"]+)"', t)[1]: (int(t[0]), t) for t in lines}


def test_status_checks():
    assert META["status_checks"] == [{"run": "bin/status"}]
    assert STATUS.stat().st_mode & 0o111
    assert "havora-core (>= 0.10.3)" in (ROOT / "debian" / "control").read_text()


def test_status_ok(tmp_path):
    result = run_status(tmp_path)
    assert result["Passwortsafe"][0] == 0
    assert "nur SSO" in result["Passwortsafe"][1]
    assert result["Passwortsafe Einstellungen"][0] == 0


def test_status_container_down(tmp_path):
    result = run_status(tmp_path, unit="failed", alive=False)
    state, text = result["Passwortsafe"]
    assert state == 2 and "Container failed" in text and "/alive nicht erreichbar" in text


def test_status_sso_off(tmp_path):
    assert run_status(tmp_path, env_text="SSO_ENABLED=false\n")["Passwortsafe"][0] == 2
    # config.json der Admin-Seite überstimmt die Umgebung
    result = run_status(tmp_path / "b", config={"sso_enabled": False})
    assert result["Passwortsafe"][0] == 2 and "SSO abgeschaltet" in result["Passwortsafe"][1]


def test_status_config_json_warn(tmp_path):
    result = run_status(tmp_path, env_text="SSO_ENABLED=true\nSIGNUPS_ALLOWED=false\nSMTP_PASSWORD=geheim\n",
                        config={"signups_allowed": True, "sso_enabled": True, "smtp_password": "anders"})
    state, text = result["Passwortsafe Einstellungen"]
    assert state == 1
    assert "abweichend: signups_allowed, smtp_password" in text
    # keine Werte im Text (Secrets)
    assert "anders" not in text and "geheim" not in text


def test_status_unreadable(tmp_path):
    result = run_status(tmp_path, env_text=None, config="{kaputt")
    assert result["Passwortsafe"][0] == 3
    assert result["Passwortsafe Einstellungen"][0] == 3
