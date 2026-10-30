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


def env(directory, config):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["ip"] = lambda v: str(ipaddress.ip_interface(v).ip)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.filters["argon2id"] = argon2id
    e.globals.update(config=config, facts=FACTS, module=META, home="/srv/hv/vault", hostname=hostname,
                     secret=lambda name: f"geheim-{name}", oidc_clients=[])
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
    """Felder wie in schema/module.schema.json von havora-core 0.8 (ohne das private Repo)."""
    allowed = {"name", "package", "tier", "user", "subids", "datasets", "requires", "publish", "hostnames",
               "oidc_clients", "databases", "secrets", "healthchecks", "notices", "files", "quadlets", "enable"}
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


def test_smtp_rejects_line_breaks():
    smtp = {"host": "relay.example.net", "encryption": "none", "sender": "vault@muster.de", "username": "a\nSSO_ONLY=false"}
    with pytest.raises(jinja2.UndefinedError):
        environment(configured(smtp=smtp))


def test_without_relay_and_notices():
    config = copy.deepcopy(CONFIG)
    del config["identity"]["authelia"]["smtp"]
    assert not any(k.startswith("SMTP_") for k in environment(config))
    notices = {n["path"]: n for n in META["notices"]}
    assert set(notices) == {"vault/smtp", "vault/password_login"}
    assert condition(notices["vault/smtp"]["when"], config)
    assert not condition(notices["vault/smtp"]["when"], CONFIG)
    assert not condition(notices["vault/smtp"]["when"], configured(smtp={"host": "x", "sender": "a@b.de",
                                                                          "encryption": "none"}) | {
        "identity": {"authelia": {}}})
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
    assert "python3-argon2" in control and "havora-core (>= 0.8.1)" in control
