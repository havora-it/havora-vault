# havora-vault

Repo `freehold-vault` (interner Codename, siehe `freehold-docs/architektur/repos.md`).

Passwortsafe von Havora Workspace, Modul `vault` für `havora` (Minimalausstattung, ADR 0024). Grundlage ist Vaultwarden (Image `havora-vault/vaultwarden` aus `freehold-images`), kompatibel mit Bitwarden-Clients (Browser-Erweiterung, Desktop, Apps). „Bitwarden“ ist eine Marke von Bitwarden Inc.; havora-vault ist weder von Bitwarden noch von den Vaultwarden-Autoren.

Stand 0.1.0:
- Vaultwarden läuft rootless im Container `havora-vault-vaultwarden` des Dienstnutzers `hv-vault`, nur auf `127.0.0.1:8222`.
- Unter `vault.<domain>` über havora-proxy, Standard **intern** (ADR 0042, ab 0.9.0: `exposure` `vault.web`, Klasse `optional`); öffentlich mit `havora exposure set vault.web public` (zieht das SSO mit). Intern synchronisieren die Apps nur im Büro bzw. über VPN, der Offline-Tresor bleibt lesbar. Die Admin-Seite `/admin` bleibt immer intern (`import havora-only-internal`, havora-proxy >= 0.24.0: WireGuard, interne Netze und Karten, der Server selbst).
- Anmeldung per SSO über Authelia (havora-identity, 2FA Pflicht), entschlüsselt wird mit dem Master-Passwort.
- Keine Selbstregistrierung: AD-Nutzer bekommen ihr Konto bei der ersten Anmeldung per SSO.
- SMTP-Relay aus der Antwortdatei, SQLite auf eigenem Dataset, Fehlversuche für CrowdSec.

## Was `havora apply` einrichtet

| Was | Wo |
|---|---|
| Home von `hv-vault`: Umgebung, Podman-Speicher | `<pool>/hv/vault` → `/srv/hv/vault` |
| SQLite (WAL), RSA-Schlüssel der Tokens, `config.json` | `<pool>/hv/vault/data` (recordsize 16K) → `/data` im Container |
| Anhänge, Sends, Icon-Cache | `<pool>/hv/vault/files` (recordsize 1M) → `/files` |
| Einstellungen und Secrets als Umgebung (`apply -n` zeigt sie ohne Diff) | `/srv/hv/vault/vaultwarden.env` (0600 `hv-vault`) |
| Quadlet | `/etc/containers/systemd/users/<UID>/havora-vault-vaultwarden.container` |
| Route bei havora-proxy | `/etc/havora/proxy.d/vault.caddy` |
| OIDC-Client `vault` bei Authelia (Secret `oidc_vault`, Redirect `https://vault.<domain>/identity/connect/oidc-signin`, PKCE S256) | Konfiguration von havora-identity |
| Admin-Token (Secret `vault_admin_token`; Vaultwarden bekommt nur den argon2id-Hash) | `/var/lib/havora/secrets/vault_admin_token` |
| CrowdSec: Journal des Containers (Kennung `vaultwarden`), Hub-Collection `Dominic-Wagner/vaultwarden` | `/etc/crowdsec/acquis.d/havora-vault.yaml`, `module/crowdsec/hub.txt` |

**Container:**
- Image `registry.havora-it.de/havora-vault/vaultwarden:1.37` (Debian-Variante), `AutoUpdate=registry`.
- Abgesichert mit `ReadOnly=true`, `NoNewPrivileges`, `DropCapability=all`; Grenzen `MemoryHigh=192M`, `MemoryMax=256M` (die Prüfung des Admin-Tokens braucht 64 MiB).
- Healthcheck `curl …/alive` mit `Notify=healthy`, `HealthOnFailure=kill`, `Restart=on-failure`, `RestartSec=10s`.
- **Weg zu Authelia:** Vaultwarden holt die OIDC-Konfiguration unter `https://sso.<domain>`. Über die öffentliche Adresse ginge das nicht, pasta gibt sie dem Container selbst. Deshalb `Network=pasta:--map-host-loopback,169.254.1.3` und `AddHost=sso.<domain>:169.254.1.3`: Der Container erreicht 127.0.0.1 des Hosts, nftables leitet 443 auf Caddy um.
- **Zertifikate:** Der Container nutzt `/etc/ssl/certs/ca-certificates.crt` des Hosts (Debian-Paket `ca-certificates`, eigene Wurzeln über `/usr/local/share/ca-certificates` und `update-ca-certificates`).
- Logs ins Journal (`LogDriver=journald`, `LogOpt=tag=vaultwarden`), Zeitstempel mit Zeitzone für den CrowdSec-Parser.

## Antwortdatei

```yaml
domain:
  primary: muster-stb.de
  hostnames: {vault: tresor}       # optional: Adresse überschreiben (Standard vault)
smtp:                              # Relay (havora-core >= 0.13.2; mit havora-mail Smarthost von Stalwart)
  host: smtp.example.net
  port: 587
  encryption: starttls             # starttls | tls | none
  username: havora@muster-stb.de
  password: secret:smtp_password   # Verweis auf secrets.yaml
  sender: noreply@muster-stb.de    # Passwortsafe sendet als "Passwortsafe <noreply@muster-stb.de>"
  # senders: {vault: "Passwortsafe <vault@muster-stb.de>"}   # eigener Absender
vault:
  password_login: false            # Standard: nur SSO; true erlaubt E-Mail + Master-Passwort ohne 2FA (Hinweis)
  log_level: info                  # error | warn | info | debug
```

- **SMTP:** über `smtp()` von havora-core (≥ 0.13.2), Absender „Passwortsafe <`smtp.sender`>“ bzw. `smtp.senders.vault`. Ist havora-mail aktiv, sendet der Passwortsafe über das lokale Stalwart (Submission `mail.<domain>:4587` über 127.0.0.1, `AddHost` im Container, Konto `havora-smtp-vault` mit App-Passwort, DKIM durch Stalwart); sonst direkt über den Abschnitt `smtp`. Ohne beides verschickt er keine Mails (Einladungen, Notfallzugriff, Hinweise auf neue Geräte); `validate`, `apply` und `status` warnen (`smtp`). Die früheren Felder `vault.smtp` und `identity.authelia.smtp` gibt es nicht mehr (`validate` meldet einen Fehler).
- **Werte mit Zeilenumbruch** (Nutzer, Passwort, Absender) brechen `apply` ab, sie könnten sonst Einstellungen in der Umgebung überschreiben.

## Anmeldung und Konten

| Einstellung | Wert | Wirkung |
|---|---|---|
| `SSO_ENABLED`, `SSO_ONLY` | `true`, `true` (bzw. `false` mit `vault.password_login`) | nur über Authelia, also mit 2FA; das Master-Passwort entschlüsselt den Tresor im Client |
| `SIGNUPS_ALLOWED` | `false` | keine Selbstregistrierung (`/identity/accounts/register/…` wird abgewiesen) |
| `SSO_SIGNUPS_ALLOWED` | `true` | wer sich bei Authelia anmelden darf (AD-Nutzer), bekommt bei der ersten Anmeldung ein Konto und legt sein Master-Passwort fest (mindestens 12 Zeichen, Stärke 3) |
| `SSO_SIGNUPS_MATCH_EMAIL` | `true` | ein vorhandenes Konto mit derselben Adresse wird verknüpft (Authelia meldet die AD-Adresse als bestätigt) |
| `SSO_AUTH_ONLY_NOT_SESSION` | `true` | SSO nur für die Anmeldung; die Sitzung führt Vaultwarden. Sonst endete sie mit dem Access-Token von Authelia nach einer Stunde, auch in den Apps. Ein gesperrtes AD-Konto kann sich nicht neu anmelden; laufende Sitzungen beendet der Abgleich gesperrter AD-Konten (siehe unten). |
| `PASSWORD_HINTS_ALLOWED` | `false` | keine Passwort-Hinweise |
| `IP_HEADER` | `X-Forwarded-For` | echte Adresse des Clients (für Sperren und CrowdSec), nur von nicht öffentlichen Adressen angenommen |

Push-Benachrichtigungen an die Apps (über einen Dienst von Bitwarden) sind aus; die Apps synchronisieren beim Öffnen. Die Website-Icons lädt Vaultwarden selbst (`ICON_SERVICE=internal`).

**Gesperrte AD-Konten** (ADR 0034, A7/A8): `bin/sync` (`havora-vault-sync.timer`, alle 15 min, root) liest die Nutzerkonten aus dem AD (`havora-samba-exec ldbsearch`) und sperrt in Vaultwarden jedes Konto mit der Mailadresse eines gesperrten AD-Kontos über die Admin-API (`/admin/users/<id>/disable`): Alle Geräte und Sitzungen enden, Apps und Browser-Erweiterung sind abgemeldet, eine neue Anmeldung geht nicht. Der Tresor bleibt unverändert. Wen der Abgleich gesperrt hat, steht in `/var/lib/havora-vault/locked.json` (root 0700; bis 0.7.1 unter `/srv/hv/vault/.sync`, das der erste Lauf nach dem Update übernimmt – nur Dateien von root ohne Symlinks, sonst Neuabgleich – und entfernt); ist das AD-Konto wieder frei, entsperrt er das Konto wieder (Apps melden sich neu an). Von Hand auf der Admin-Seite gesperrte Konten bleiben gesperrt. An der Admin-Seite meldet sich der Abgleich nur an, wenn seit dem letzten Lauf ein AD-Konto gesperrt oder freigegeben wurde (`/var/lib/havora-vault/checked.json`), weil Vaultwarden nur drei Anmeldungen in fünf Minuten zulässt. Ist das AD nicht lesbar, ändert der Lauf nichts. Ergebnis in `/var/lib/havora-vault/state.json`, Dienst „Passwortsafe Abgleich“ in `havora status`.

**Admin-Seite:** `https://vault.<domain>/admin` über WireGuard bzw. aus dem Firmennetz, Token: `cat /var/lib/havora/secrets/vault_admin_token` (als root). Einstellungen, die dort gespeichert werden, landen in `/srv/hv/vault/data/config.json` und gehen der Antwortdatei vor; Einstellungen besser über die Antwortdatei ändern.

## Branding und Sprache der Mails

Übersicht und Rechtslage: `architektur/branding.md` in freehold-docs. Grundsätze (Thorsten, 2026-11-01): Logo nur auf den Seiten für Nutzer, nicht in der Admin-Seite (`/admin` bleibt Vaultwarden); die Software dahinter bleibt erkennbar.

- **Web-Tresor** (mit `havora-branding`): eigenes CSS (`templates/scss/user.vaultwarden.scss.hbs`, Vaultwarden ab 1.33): Logo auf Anmeldeseite, Ladebildschirm und in der Seitenleiste, Farben Dämmerung/Nacht. Hell und dunkel: der Web-Tresor folgt in der Vorgabe dem Gerät und ist in den Einstellungen umschaltbar; das Logo gibt es für beide Modi. Fußzeile „Vaultwarden Web <version>“ und der Hinweis auf Bitwarden bleiben sichtbar.
- **Mails** (mit `havora-branding`): Kopf mit Havora-Logo (`https://vault.<domain>/_havora/branding/logo-hell.png`), Fuß „Passwortsafe von Havora Workspace · auf Basis von Vaultwarden“ (Link zum Quellcode) statt des GitHub-Symbols.
- **Sprache der Mails:** aus `customer.locale` (wie die Mails von Authelia in havora-identity): `de_*` deutsch, sonst die englischen von Vaultwarden. Die deutschen Vorlagen liegen fertig unter `module/vorlagen/de/email/`, erzeugt mit `tools/vaultwarden-mail-de.py <vaultwarden-quellen> module/vorlagen/de/email` aus den Vorlagen von Vaultwarden 1.37.4 (Anrede Sie, Dienstname „Passwortsafe“). Nach einem Minor-Update von Vaultwarden neu erzeugen; das Skript bricht ab, wenn englische Sätze übrig bleiben.
- **Ablauf:** `havora apply` rendert die Branding-Vorlagen nach `/srv/hv/vault/branding/`. Beim Start stellt `bin/templates` (ExecStartPre) `templates/` (`TEMPLATES_FOLDER`) zusammen: deutsche Mails nach Sprache, Branding nur, wenn `/usr/share/havora/branding/web/` vorhanden ist. Ohne havora-branding und mit englischer Sprache bleibt Vaultwarden unverändert; wird havora-branding später installiert, wirkt es nach dem nächsten Neustart des Containers.
- Bitwarden-Marken tauchen nicht auf. Favicon und Seitentitel des Web-Tresors lassen sich ohne Eingriff in den Code nicht ändern und bleiben die von Vaultwarden.
- Kopf und Fuß ersetzen `email_header.hbs`, `email_footer.hbs` und `email_footer_text.hbs` aus Vaultwarden 1.37.4; nach einem Minor-Update prüfen.

## CrowdSec

Der Parser `Dominic-Wagner/vaultwarden-logs` erkennt falsche Admin-Token, Passwörter (nur mit `vault.password_login`) und 2FA-Codes mit der Adresse des Clients, die Szenarien `vaultwarden-bf` und `vaultwarden-bf_user-enum` sperren nach fünf Versuchen in der Minute. Fehlversuche bei der SSO-Anmeldung zählt Authelia (eigene Sperre). Ein falsches Master-Passwort fällt nur im Client auf, der Server sieht es nicht.

## Status

`havora status` (`--checkmk`, `--json`, Tabelle) zeigt über `status_checks` (havora-core ab 0.10.0) zwei Dienste aus `module/bin/status` (nur lesend, als root):

- **Havora Passwortsafe:** CRIT, wenn der Container nicht aktiv ist (`systemctl --user -M hv-vault@`), `http://127.0.0.1:8222/alive` nicht antwortet oder SSO aus ist (`SSO_ENABLED` in `vaultwarden.env`, von `config.json` überstimmt). Sonst OK mit der Anmeldeart (nur SSO bzw. SSO und Master-Passwort).
- **Havora Passwortsafe Einstellungen:** WARN, sobald die Admin-Seite `/srv/hv/vault/data/config.json` gespeichert hat; die Datei geht der Antwortdatei vor. Der Text nennt die abweichenden Einstellungen (nur Namen, keine Werte). Abhilfe: Einstellungen in die Antwortdatei übernehmen, Datei löschen, Container neu starten.

Ein Alter der Sicherung gibt es nicht: Das Modul sichert die SQLite nicht selbst, das übernehmen Snapshots und Replikation von `<pool>/hv/vault/data`.

## Bauen und testen

Gemeinsames Testkit aus havora-core (`havora-core-testkit`, ADR 0046), im Arbeitsbereich mit freehold-core daneben (nur auf pvebuild bzw. in der CI):

```
sh ../freehold-core/testkit/run-in-container.sh .     # SUITE=trixie (Standard)
PYTHONPATH=../freehold-core python3 -m havora_testkit.workspace .. . <ausgabe>   # mit identity, proxy, crowdsec aus dem Arbeitsbereich
python3 ../freehold-ci/lint/quadlet-lint.py --dryrun module/quadlet
```

Die Forgejo-CI ruft `module-test` aus freehold-ci: Lint (shellcheck, pyflakes3, gitleaks), pytest mit dem echten Renderer (Modulvertrag, Schema, Umgebung, SMTP-Varianten, Route, Quadlet-Regeln), Paketbau, lintian, Installationstest, Quadlet-Lint, Modulvertrag. Zusätzliche Pakete für die Tests stehen in `tests/ci-packages`.

### E2E auf der VM

```
tests/vm/eingabe.sh <arbeitsbereich> <eingabe>   # lokal: Pakete bauen (core, firewall, crowdsec, proxy, identity, vault), Testdateien
tests/vm/run-e2e.sh <eingabe> [--keep]           # auf dem Proxmox der Sandbox, VM 9270 (10.91.0.170; VMID, IP, MAC übersteuerbar)
```

Aufbau wie bei havora-proxy (Pebble als ACME-CA, Knot für DNS-01, Namespace `extern` mit 192.0.2.7 als öffentlicher Client) und havora-identity (Test-SMTP auf `10.77.0.1:1025`, AD-Nutzer mit TOTP). Prüfungen:

- `apply`, Idempotenz, Container healthy, `havora status` ohne Warnung, Port nur auf 127.0.0.1.
- Anmeldung per SSO durch den Proxy aus dem Namespace `extern`: Authelia mit Passwort und TOTP, Zustimmung, Konto mit Master-Passwort einrichten (Schlüssel wie ein Client), zweite Anmeldung liefert den verschlüsselten Schlüssel, der sich nur mit dem Master-Passwort öffnen lässt.
- Registrierung und Anmeldung mit Passwort abgewiesen, `/admin` von außen 403, intern Anmeldung mit dem Token, Test-Mail über das Relay.
- Status: beide Dienste OK; eine `config.json` ergibt WARN „Passwortsafe Einstellungen“.
- CrowdSec: Collection installiert, falsche Admin-Token geparst (mit der Adresse des Clients); falsche Admin-Token bremst Vaultwarden selbst (3 je 5 min, dann 429), die Schwelle von `vaultwarden-bf` (5 je Minute) erreicht `/admin` daher nicht.
- Neustart: Entsperren über Tang, healthy, Anmeldung per SSO weiter möglich (SQLite erhalten).

## Offen

- **Datenbank:** SQLite, solange es kein gemeinsames PostgreSQL gibt (`havora-db` noch nicht gebaut). Umzug auf PostgreSQL später per `vaultwarden` Export/Import bzw. pgloader.
- **Push an die Apps** braucht den Relay-Dienst von Bitwarden (Installations-ID); bewusst aus.

Lizenz: AGPL-3.0-or-later.

## Dashboard

Ab 0.6.0 meldet das Modul Kacheln für das Dashboard unter `start.<domain>/portal/` an (`portal` in `module.yaml`, Modulvertrag aus havora-core 0.67.0, Darstellung havora-proxy 0.17.0): Passwörter (Dienste), Bitwarden (Apps). Gäste sehen keine Kacheln.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
