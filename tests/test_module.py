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
        "password": "secret:smtp_password", "sender": "Kanzlei <sso@muster.de>"}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24", "fd00:1::/64"]},
    "identity": {"authelia": {}},
    "smtp": SMTP,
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


def smtp_helper(config, module):
    """Nachbau von smtp() aus havora-core 0.13.2 (Renderer._smtp). havora-mail
    gilt als aktiv, wenn config den Abschnitt mail hat: Dann sendet das Modul
    über Stalwart (Konto havora-smtp-<modul>), sonst direkt über smtp."""
    def smtp(name=None):
        primary = config["domain"]["primary"]
        name = name or (META.get("smtp") or {}).get("name")
        shared = config.get("smtp") or {}
        local = "mail" in config and module != "mail"
        if not shared and not local:
            return None
        if module in shared.get("senders", {}):
            sender_name, address = split_sender(shared["senders"][module])
        else:
            sender_name, address = split_sender(shared.get("sender") or f"noreply@{primary}")
            sender_name = name or sender_name
        common = {"sender": f"{sender_name} <{address}>" if sender_name else address,
                  "sender_name": sender_name, "sender_address": address}
        if local:
            return {"source": "mail", "local": True, "host": f"mail.{primary}", "port": 4587,
                    "encryption": "starttls", "username": f"havora-smtp-{module}@{primary}",
                    "password": f"geheim-smtp_{module}", **common}
        encryption = shared.get("encryption", "starttls")
        password = shared.get("password")
        return {"source": "smtp", "local": False, "host": shared["host"],
                "port": shared.get("port") or {"starttls": 587, "tls": 465, "none": 25}[encryption],
                "encryption": encryption, "username": shared.get("username"),
                "password": f"geheim-{password[7:]}" if password else None, **common}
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
                     smtp=smtp_helper(config, "vault"), smtp_local=lambda: "mail" in config,
                     visibility=fake_visibility(config))
    return e


def fake_visibility(config):
    """Nachbau von visibility() (havora-core >= 0.109.0): vault.web, Standard intern."""
    def visibility(label):
        assert label == "vault", label
        return ((config.get("access") or {}).get("exposure") or {}).get("vault.web", "internal")
    return visibility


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
    assert META["name"] == "vault" and META["package"] == "havora-vault" and META["tier"] == "standard"
    assert META["user"] == "hv-vault"
    assert META["requires"] == ["host", "identity", "proxy"]
    # Namen nur unter exposure (ADR 0042)
    assert "hostnames" not in META and "internal_hostnames" not in META
    assert [(e["id"], e["class"], e["hostnames"]) for e in META["exposure"]] == [("web", "optional", ["vault"])]
    datasets = {d["name"]: d.get("properties", {}) for d in META["datasets"]}
    assert datasets == {"vault": {}, "vault/data": {"recordsize": "16K"}, "vault/files": {"recordsize": "1M"}}
    assert META["secrets"] == [{"name": "vault_admin_token", "type": "token"}]
    assert META["healthchecks"] == ["havora-vault-vaultwarden"]
    for entry in META["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file(), entry["template"]
    templates = MODULE / "templates"
    assert {e["template"] for e in META["files"]} == {str(p.relative_to(templates))
                                                      for p in templates.rglob("*") if p.is_file()}
    assert [q["file"] for q in META["quadlets"]] == ["havora-vault-vaultwarden.container"]
    assert {p.name for p in (MODULE / "quadlet").iterdir()} == {"havora-vault-vaultwarden.container"}


def test_module_yaml_against_core_schema_shape():
    """Felder wie in schema/module.schema.json von havora-core 0.10 (ohne das private Repo)."""
    allowed = {"name", "package", "tier", "user", "subids", "datasets", "requires", "publish", "hostnames", "exposure",
               "oidc_clients", "databases", "smtp", "secrets", "healthchecks", "notices", "files", "quadlets", "enable", "status_checks", "portal"}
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


@pytest.mark.parametrize("encryption, security, port", [("starttls", "starttls", "587"), ("tls", "force_tls", "465"),
                                                         ("none", "off", "25")])
def test_smtp_direct(encryption, security, port):
    """Ohne havora-mail direkt über smtp: Name Passwortsafe, Adresse aus sender."""
    e = environment(shared(encryption=encryption))
    assert e["SMTP_HOST"] == "relay.example.net" and e["SMTP_SECURITY"] == security and e["SMTP_PORT"] == port
    assert e["SMTP_FROM"] == "noreply@muster.de" and e["SMTP_FROM_NAME"] == "Passwortsafe"
    assert e["SMTP_USERNAME"] == "havora" and e["SMTP_PASSWORD"] == "geheim-relay_password"
    e = environment(shared(port=2525, senders={"vault": "Tresor <vault@muster.de>", "identity": "Login <sso@muster.de>"}))
    assert e["SMTP_PORT"] == "2525" and e["SMTP_FROM"] == "vault@muster.de" and e["SMTP_FROM_NAME"] == "Tresor"
    config = shared()
    del config["smtp"]["username"], config["smtp"]["password"]
    e = environment(config)
    assert "SMTP_USERNAME" not in e and "SMTP_PASSWORD" not in e
    assert "AddHost=mail." not in render("havora-vault-vaultwarden.container", config, quadlet=True)


SHARED = {"host": "relay.example.net", "encryption": "tls", "username": "havora",
          "password": "secret:relay_password", "sender": "Kanzlei <noreply@muster.de>"}


def shared(**smtp):
    config = copy.deepcopy(CONFIG)
    config["smtp"] = dict(SHARED, **smtp)
    return config


def test_smtp_via_stalwart():
    """Mit havora-mail: Submission von Stalwart über 127.0.0.1, Konto havora-smtp-vault."""
    config = dict(shared(), mail={})
    e = environment(config)
    assert e["SMTP_HOST"] == "mail.muster.de" and e["SMTP_PORT"] == "4587" and e["SMTP_SECURITY"] == "starttls"
    assert e["SMTP_USERNAME"] == "havora-smtp-vault@muster.de" and e["SMTP_PASSWORD"] == "geheim-smtp_vault"
    assert e["SMTP_FROM"] == "noreply@muster.de" and e["SMTP_FROM_NAME"] == "Passwortsafe"
    assert "AddHost=mail.muster.de:169.254.1.3" in render("havora-vault-vaultwarden.container", config, quadlet=True)
    # auch ohne smtp (Stalwart stellt direkt zu)
    config = dict(CONFIG, mail={})
    del config["smtp"]
    assert environment(config)["SMTP_HOST"] == "mail.muster.de"


def test_smtp_rejects_line_breaks():
    with pytest.raises(jinja2.UndefinedError):
        environment(shared(username="a\nSSO_ONLY=false"))


def test_without_relay_and_notices():
    config = copy.deepcopy(CONFIG)
    del config["smtp"]
    assert not any(k.startswith("SMTP_") for k in environment(config))
    notices = {n["path"]: n for n in META["notices"]}
    assert set(notices) == {"smtp", "vault/password_login"}
    missing = notices["smtp"]["when"]
    assert condition(missing, config)
    assert not condition(missing, CONFIG)
    assert not condition(missing, dict(config, mail={}))
    assert condition(notices["vault/password_login"]["when"], configured(password_login=True))
    assert not condition(notices["vault/password_login"]["when"], CONFIG)


def test_branding_templates():
    """CSS und Mail-Vorlagen: Havora-Logo über havora-proxy, Handlebars unverändert, Vaultwarden als Grundlage genannt."""
    files = {e["template"]: e for e in META["files"] if e["template"].startswith("branding/")}
    assert set(files) == {"branding/user.vaultwarden.scss.hbs.j2", "branding/email_header.hbs.j2",
                          "branding/email_footer.hbs.j2", "branding/email_footer_text.hbs.j2"}
    for name, entry in files.items():
        assert entry["dest"].startswith("{{ home }}/branding/") and entry["owner"] == "hv-vault"
        assert entry["reload"] == ["havora-vault-vaultwarden.service"] and entry["restart"] is True
    scss = render("branding/user.vaultwarden.scss.hbs.j2")
    assert "url('/_havora/branding/logo-hell.svg')" in scss and "--color-brand-700: #1e3a5f;" in scss
    assert scss.count("{") == scss.count("}") and "{{" not in scss and "{#" not in scss
    assert "bitwarden" not in scss.lower()
    header = render("branding/email_header.hbs.j2")
    assert '<img src="https://vault.muster.de/_havora/branding/logo-hell.png" alt="Havora Workspace"' in header
    assert "<title>Passwortsafe</title>" in header and "logo-gray.png" not in header
    assert header.lstrip().startswith("<!DOCTYPE html") and "{#" not in header
    footer = render("branding/email_footer.hbs.j2")
    assert "Passwortsafe von Havora Workspace · auf Basis von <a" in footer and "github.com/dani-garcia/vaultwarden" in footer
    assert "mail-github.png" not in footer and footer.rstrip().endswith("</html>")
    text = render("branding/email_footer_text.hbs.j2")
    assert text.startswith("===\nPasswortsafe von Havora Workspace") and "Vaultwarden" in text
    english = copy.deepcopy(CONFIG)
    english["customer"]["locale"] = "en_US"
    assert "Password safe of Havora Workspace · based on <a" in render("branding/email_footer.hbs.j2", english)
    # Hostname aus der Antwortdatei übersteuert
    config = copy.deepcopy(CONFIG)
    config["domain"]["hostnames"] = {"vault": "tresor"}
    assert "https://tresor.muster.de/_havora/branding/" in render("branding/email_header.hbs.j2", config)


def test_templates_in_quadlet():
    _, text = quadlet()
    assert "Volume=%h/templates:/templates:ro" in text
    assert "ExecStartPre=/usr/share/havora/modules/vault/bin/templates %h de" in text
    config = copy.deepcopy(CONFIG)
    config["customer"]["locale"] = "en_GB"
    assert "bin/templates %h en" in render("havora-vault-vaultwarden.container", config, quadlet=True)
    assert environment()["TEMPLATES_FOLDER"] == "/templates"


@pytest.mark.parametrize("lang,branding,expected", [
    ("de", True, {"email/welcome.hbs", "email/email_header.hbs", "scss/user.vaultwarden.scss.hbs"}),
    ("de", False, {"email/welcome.hbs"}),
    ("en", True, {"email/email_header.hbs", "scss/user.vaultwarden.scss.hbs"}),
    ("en", False, set()),
])
def test_templates_script(tmp_path, lang, branding, expected):
    import os
    import subprocess
    home = tmp_path / "home"
    (home / "branding" / "email").mkdir(parents=True)
    (home / "branding" / "scss").mkdir()
    (home / "branding" / "email" / "email_header.hbs").write_text("kopf")
    (home / "branding" / "scss" / "user.vaultwarden.scss.hbs").write_text("css")
    (home / "templates").mkdir()
    (home / "templates" / "alt").write_text("weg")
    web = tmp_path / "web"
    web.mkdir()
    if branding:
        (web / "logo-hell.svg").write_text("<svg/>")
    env = dict(os.environ, HAVORA_VAULT_SHARE=str(MODULE), HAVORA_BRANDING_WEB=str(web))
    subprocess.run([str(MODULE / "bin" / "templates"), str(home), lang], check=True, env=env)
    found = {str(p.relative_to(home / "templates")) for p in (home / "templates").rglob("*") if p.is_file()}
    assert expected <= found and "alt" not in found
    if lang == "en":
        assert found == expected


# Mail-Vorlagen von Vaultwarden 1.37.4 (src/static/templates/email), ohne Kopf und Fuß
MAILS = ("admin_account_recovery change_email change_email_existing change_email_invited delete_account "
         "emergency_access_invite_accepted emergency_access_invite_confirmed emergency_access_recovery_approved "
         "emergency_access_recovery_initiated emergency_access_recovery_rejected emergency_access_recovery_reminder "
         "emergency_access_recovery_timed_out incomplete_2fa_login invite_accepted invite_confirmed "
         "new_device_logged_in protected_action pw_hint_none pw_hint_some recover_twofactor register_verify_email "
         "send_2fa_removed_from_org send_emergency_access_invite send_org_invite send_single_org_removed_from_org "
         "smtp_test sso_change_email twofactor_email verify_email welcome welcome_must_verify").split()


def test_german_mails():
    """Alle Mails auf Deutsch (Text und HTML), ohne englische Reste, Handlebars wie im Original."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("mail_de", ROOT / "tools" / "vaultwarden-mail-de.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    directory = MODULE / "vorlagen" / "de" / "email"
    names = {p.name for p in directory.iterdir()}
    assert names == {f"{m}{ext}" for m in MAILS for ext in (".hbs", ".html.hbs")}
    for name in sorted(names):
        text = (directory / name).read_text()
        assert tool.leftovers(text) == [], name
        subject, sep, body = text.partition("<!---------------->")
        assert sep and subject.strip(), name
        partial = "{{> email/email_footer }}" if name.endswith(".html.hbs") else "{{> email/email_footer_text }}"
        assert partial in body, name
        assert text.count("{{") == text.count("}}"), name
    welcome = (directory / "welcome.hbs").read_text()
    assert welcome.startswith("Willkommen\n") and "Danke, dass Sie unter {{url}} ein Konto angelegt haben." in welcome


@pytest.mark.parametrize("visibility", ["internal", "public"])
def test_proxy_route(visibility):
    config = copy.deepcopy(CONFIG)
    if visibility == "public":
        config["access"]["exposure"] = {"vault.web": "public"}
    route = render("proxy.caddy.j2", config)
    assert route.startswith("# Von havora verwaltet")
    assert f"vault.muster.de {{\n\timport havora-{visibility}\n" in route
    # /admin immer intern, auch wenn der Dienst öffentlich ist (Baustein von havora-proxy >= 0.24.0)
    assert "@vault_admin path /admin /admin/*" in route
    admin = route[route.index("handle @vault_admin {"):]
    assert admin.index("import havora-only-internal") < admin.index("reverse_proxy 127.0.0.1:8222")
    assert "remote_ip" not in route
    assert route.count("reverse_proxy 127.0.0.1:8222") == 2
    # Klammern ausgeglichen (Caddyfile)
    assert route.count("{") == route.count("}")


def test_exposure_declaration():
    (web,) = META["exposure"]
    assert web.get("default", "internal") == "internal" and web["needs"] == ["identity.sso"]
    for key in ("label", "reason", "if_internal"):
        assert web[key]["de"] and web[key]["en"]
    assert web["paths"][0]["path"] == "/admin" and web["paths"][0]["zone"] == "internal"


def test_module_lint_with_core():
    modules = pytest.importorskip("havora.modules")
    assert modules.lint_module(MODULE) == []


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
    good = {"password_login": True, "log_level": "warn"}
    assert not list(validator.iter_errors(good))
    assert not list(validator.iter_errors({}))
    # vault.smtp entfernt (havora-core 0.13.2): nur noch der gemeinsame Abschnitt smtp
    for bad in ({"password_login": "ja"}, {"smtp": {"host": "x", "sender": "a@b.de"}},
                {"signups": True}, {"log_level": "trace"}):
        assert list(validator.iter_errors(bad)), bad


def test_package_install_paths():
    install = (ROOT / "debian" / "havora-vault.install").read_text().split()
    assert install == ["module/*", "usr/share/havora/modules/vault"]
    control = (ROOT / "debian" / "control").read_text()
    assert "python3-argon2" in control and "havora-core (>= 0.138.0)" in control


# --- havora status (module.yaml: status_checks) -------------------------------

STATUS = MODULE / "bin" / "status"


def run_status(tmp_path, env_text="SSO_ENABLED=true\nSSO_ONLY=true\n", config=None, unit="active", alive=True,
               sync=None, now=None):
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
    if sync is not None:
        (tmp_path / "state").mkdir()
        (tmp_path / "state" / "state.json").write_text(json.dumps(sync))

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
        env = dict(os.environ, HAVORA_HOME=str(home), HAVORA_MODULE="vault", HAVORA_VAULT_STATE=str(tmp_path / "state"),
                   HAVORA_VAULT_URL=f"http://127.0.0.1:{port}", HAVORA_VAULT_UNIT_STATE=unit)
        if now is not None:
            env["HAVORA_VAULT_NOW"] = str(now)
        done = subprocess.run([str(STATUS)], capture_output=True, text=True, env=env, timeout=30)
    finally:
        if alive:
            server.shutdown()
            server.server_close()
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    # Format von havora-core (MODULE_LINE): <zustand> "<name>" <metriken> <text>
    assert len(lines) == 3
    for text in lines:
        assert re.match(r'^[0-3] "[^"]+" - \S', text), text
    return {re.match(r'^\d "([^"]+)"', t)[1]: (int(t[0]), t) for t in lines}


def test_status_checks():
    assert META["status_checks"] == [{"run": "bin/status"}]
    assert STATUS.stat().st_mode & 0o111
    assert "havora-core (>= 0.138.0)" in (ROOT / "debian" / "control").read_text()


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


def test_status_sync(tmp_path):
    import datetime
    assert run_status(tmp_path / "a")["Passwortsafe Abgleich"][0] == 0
    when = datetime.datetime(2026, 11, 6, 12, 0, tzinfo=datetime.timezone.utc)
    ok = {"time": when.isoformat(), "ok": True, "locked": [], "reactivated": []}
    assert run_status(tmp_path / "b", sync=ok, now=when.timestamp() + 600)["Passwortsafe Abgleich"][0] == 0
    stale = run_status(tmp_path / "c", sync=ok, now=when.timestamp() + 7200)["Passwortsafe Abgleich"]
    assert stale[0] == 1 and "vor 120 min" in stale[1]
    failed = run_status(tmp_path / "d", sync={"time": when.isoformat(), "ok": False, "error": "AD nicht lesbar"},
                        now=when.timestamp())["Passwortsafe Abgleich"]
    assert failed[0] == 1 and "AD nicht lesbar" in failed[1]


# --- bin/sync: gesperrte AD-Konten (ADR 0034, A7/A8) -------------------------

SYNC = MODULE / "bin" / "sync"
LDIF = """# record 1
dn: CN=Anna Alt,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: anna.alt
mail: Anna.Alt@muster.de
userAccountControl: {anna}

dn: CN=Ben,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: ben
mail: ben@muster.de
userAccountControl: 512

dn: CN=Ohne Mail,CN=Users,DC=ad,DC=muster,DC=de
sAMAccountName: ohne.mail
userAccountControl: 514
"""


class FakeVaultwarden:
    """Admin-API von Vaultwarden: Anmeldung per Formular, Cookie VW_ADMIN, /admin/users, POST …/disable|enable."""

    def __init__(self):
        import http.server
        import threading
        self.users = [{"id": "u-anna", "email": "anna.alt@muster.de", "userEnabled": True},
                      {"id": "u-ben", "email": "ben@muster.de", "userEnabled": True},
                      {"id": "u-hand", "email": "hand@muster.de", "userEnabled": False}]
        self.calls = []
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self, code, body=b"", cookie=None):
                self.send_response(code)
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                fake.calls.append(("POST", self.path, body))
                if self.path == "/admin":
                    if body == "token=geheim":
                        return self.reply(200, b"<html>", "VW_ADMIN=x; Path=/admin; HttpOnly")
                    return self.reply(401, b"<html>")
                if "VW_ADMIN=x" not in (self.headers.get("Cookie") or ""):
                    return self.reply(401)
                assert self.headers.get("Content-Type") == "application/json"
                _, _, _, uid, action = self.path.split("/")
                for user in fake.users:
                    if user["id"] == uid:
                        user["userEnabled"] = action == "enable"
                self.reply(200)

            def do_GET(self):
                fake.calls.append(("GET", self.path, ""))
                if "VW_ADMIN=x" not in (self.headers.get("Cookie") or ""):
                    return self.reply(401)
                self.reply(200, json.dumps(fake.users).encode())

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def vaultwarden(tmp_path):
    fake = FakeVaultwarden()
    yield fake
    fake.close()


def run_sync(tmp_path, fake, anna=514, token="geheim", ldif=None):
    import os
    import subprocess
    (tmp_path / "ldif").write_text(ldif if ldif is not None else LDIF.format(anna=anna))
    samba = tmp_path / "samba"
    samba.write_text('#!/bin/sh\necho "$*" >>"$LOG"\ncat "$LDIF"\n')
    samba.chmod(0o755)
    (tmp_path / "token").write_text(token + "\n")
    env = dict(os.environ, HAVORA_SAMBA_EXEC=str(samba), HAVORA_VAULT_HOME=str(tmp_path / "home"),
               HAVORA_VAULT_STATE=str(tmp_path / "state"),
               HAVORA_VAULT_URL=fake.url, HAVORA_VAULT_TOKEN_FILE=str(tmp_path / "token"),
               LDIF=str(tmp_path / "ldif"), LOG=str(tmp_path / "log"))
    (tmp_path / "home").mkdir(exist_ok=True)
    return subprocess.run([str(SYNC)], capture_output=True, text=True, env=env, timeout=30)


def state(tmp_path, name):
    return json.loads((tmp_path / "state" / name).read_text())


def test_sync_locks_and_reactivates(tmp_path, vaultwarden):
    done = run_sync(tmp_path, vaultwarden)
    assert done.returncode == 0, done.stderr
    assert "ldbsearch -H /var/lib/samba/private/sam.ldb (sAMAccountType=805306368)" in (tmp_path / "log").read_text()
    posts = [c[1] for c in vaultwarden.calls if c[0] == "POST" and c[1] != "/admin"]
    assert posts == ["/admin/users/u-anna/disable"]
    assert state(tmp_path, "locked.json") == [{"id": "u-anna", "email": "anna.alt@muster.de", "ad": "anna.alt"}]
    assert state(tmp_path, "state.json")["ok"] and "gesperrt: anna.alt" in done.stdout
    assert oct((tmp_path / "state").stat().st_mode & 0o777) == "0o700"
    assert not (tmp_path / "home" / ".sync").exists()
    # Nichts Neues: keine Anmeldung an der Admin-Seite (Ratenbegrenzung)
    vaultwarden.calls.clear()
    assert run_sync(tmp_path, vaultwarden).returncode == 0
    assert vaultwarden.calls == []
    # AD-Konto wieder frei: Konto wieder frei, von Hand gesperrtes bleibt
    done = run_sync(tmp_path, vaultwarden, anna=512)
    assert done.returncode == 0, done.stderr
    posts = [c[1] for c in vaultwarden.calls if c[0] == "POST" and c[1] != "/admin"]
    assert posts == ["/admin/users/u-anna/enable"]
    assert state(tmp_path, "locked.json") == []
    assert [u["userEnabled"] for u in vaultwarden.users] == [True, True, False]


def test_sync_keeps_lock_when_ad_account_gone(tmp_path, vaultwarden):
    assert run_sync(tmp_path, vaultwarden).returncode == 0
    without_anna = "dn: CN=Ben" + LDIF.split("dn: CN=Ben")[1]
    vaultwarden.calls.clear()
    assert run_sync(tmp_path, vaultwarden, ldif=without_anna).returncode == 0
    assert vaultwarden.calls == []
    assert state(tmp_path, "locked.json")[0]["id"] == "u-anna"
    assert vaultwarden.users[0]["userEnabled"] is False


def test_sync_wrong_token_and_ad_down(tmp_path, vaultwarden):
    done = run_sync(tmp_path, vaultwarden, token="falsch")
    assert done.returncode == 1 and "abgewiesen" in done.stderr
    assert state(tmp_path, "state.json")["ok"] is False
    assert not (tmp_path / "state" / "locked.json").exists()
    (tmp_path / "samba").write_text("#!/bin/sh\necho kein DC >&2\nexit 1\n")
    import os
    import subprocess
    env = dict(os.environ, HAVORA_SAMBA_EXEC=str(tmp_path / "samba"), HAVORA_VAULT_HOME=str(tmp_path / "home"),
               HAVORA_VAULT_STATE=str(tmp_path / "state"),
               HAVORA_VAULT_URL=vaultwarden.url, HAVORA_VAULT_TOKEN_FILE=str(tmp_path / "token"))
    vaultwarden.calls.clear()
    done = subprocess.run([str(SYNC)], capture_output=True, text=True, env=env, timeout=30)
    assert done.returncode == 1 and "AD nicht lesbar" in done.stderr and vaultwarden.calls == []


def test_sync_units():
    rules = (ROOT / "debian" / "rules").read_text()
    assert "--name=havora-vault-sync --no-enable" in rules
    assert META["enable"] == ["havora-vault-sync.timer"]
    timer = (ROOT / "debian" / "havora-vault.havora-vault-sync.timer").read_text()
    assert "OnUnitActiveSec=15min" in timer
