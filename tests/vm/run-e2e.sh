#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-vault auf dem Proxmox der Sandbox (als root dort): frische VM
# mit bashclub OS aus der ISO, havora-identity + havora-proxy + havora-vault
# (und was sie brauchen) aus <eingabe>, havora apply, Container healthy,
# Anmeldung per SSO über Authelia mit TOTP, Master-Passwort, Registrierung
# abgewiesen, /admin von außen 403 und intern mit Token, Test-Mail über das
# Relay, CrowdSec, Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9270}
ip=${IP:-10.91.0.170}
mac=${MAC:-52:54:00:91:01:70}
infra=10.91.0.20
domain=e2e.example.org
failed=0
out=/tmp/e2e-vault-$vmid
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -12
		failed=$((failed + 1))
	fi
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
# Prüfungen aus checks.sh von havora-proxy (Testnetz, Zertifikat)
pc() { sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh $*"; }
# vault-e2e.py aus dem Namespace extern (öffentlicher Client 192.0.2.7)
ext() { sut "ip netns exec extern env VAULT_ADDR=192.0.2.1 python3 /root/vault-e2e.py $*"; }
# vom Server selbst (intern)
loc() { sut "VAULT_ADDR=127.0.0.1 python3 /root/vault-e2e.py $*"; }
id_e2e() { sut "python3 /root/identity-e2e.py $*"; }
# Container eines Dienstes aus havora status --json: <dienst> "<komponenten>"
healthy() {
	sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == sys.argv[1] and not c["oneshot"]:
        print(c["component"], c["active_state"], c["health"], c["image"])' "$1" >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in $2; do
		grep -q "^$c active healthy registry.havora-it.de/havora-$1/" "$out-containers.txt" || return 1
	done
	[ "$(wc -l <"$out-containers.txt")" -eq "$(echo $2 | wc -w)" ]
}
# curl vom Proxmox (10.91.0.1, internes Netz) an den Proxy des Servers
curl_intern() { curl -sS --max-time 15 --cacert "$out-root.pem" --resolve "vault.$domain:443:$ip" "$@"; }
admin_intern_200() { [ "$(curl_intern -o /dev/null -w '%{http_code}' "https://vault.$domain/admin")" = 200 ]; }

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8170} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

thp=$(infra "sudo tang-show-keys" | head -1)
disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
sut "mkdir -p /root/e2e"
scp $ssh_opts -q "$input"/* "root@$ip:/root/e2e/"
sut "cp /root/e2e/sut-prepare.sh /root/e2e/crowdsec-apt-source.sh /root/e2e/havora-thirdparty.asc /root/e2e/identity-e2e.py /root/e2e/smtp-sink.py /root/e2e/vault-e2e.py /root/"
check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
check "Testnetz: Pebble, Knot, Namespace extern" pc testnetz
# Der Authelia-Ersatz aus checks.sh (Port 9091) wird hier nicht gebraucht,
# Authelia selbst lauscht dort
sut "systemctl stop e2e-backend.service"
sut "printf 'smtp_password: e2e-platzhalter-smtp\n' >>/root/secrets.yaml && sed 's/__TANG_THP__/$thp/' /root/e2e/havora.yaml >/root/havora.yaml"
check "Antwortdatei mit Wurzel der ACME-CA" pc antwortdatei
check "Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/*.deb"
[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }

echo "== Einrichtung"
check "havora validate ohne Warnung zu vault" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -q 'vault/'"
check "havora apply -n: vaultwarden.env ohne Inhalt, Quadlet, Route" sut "havora apply -n >/tmp/plan.txt; grep -q 'vaultwarden.env: neu, 0600 hv-vault (enthält Secrets' /tmp/plan.txt && grep -q 'havora-vault-vaultwarden.container' /tmp/plan.txt && grep -q 'proxy.d/vault.caddy' /tmp/plan.txt && ! grep -q 'SSO_CLIENT_SECRET' /tmp/plan.txt"
check "havora apply" sut "havora apply"
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "Vaultwarden healthy (havora status --json)" healthy vault vaultwarden
check "Samba, Authelia, SAMADCON healthy" healthy identity "samba authelia samadcon"
check "Caddy healthy" healthy proxy caddy
check "Datasets vault/data (16K) und vault/files (1M), Eigentümer hv-vault" sut "zfs get -H -o value recordsize rpool/hv/vault/data | grep -qx 16K && zfs get -H -o value recordsize rpool/hv/vault/files | grep -qx 1M && test \$(stat -c %U /srv/hv/vault/data) = hv-vault && test -s /srv/hv/vault/data/db.sqlite3"
check "Umgebung 0600 hv-vault, ADMIN_TOKEN als argon2id-Hash, Klartext nur in secrets" sut "test \"\$(stat -c '%a %U' /srv/hv/vault/vaultwarden.env)\" = '600 hv-vault' && grep -qF 'ADMIN_TOKEN=\$argon2id\$v=19\$m=65540,t=3,p=4\$' /srv/hv/vault/vaultwarden.env && ! grep -qF \"\$(cat /var/lib/havora/secrets/vault_admin_token)\" /srv/hv/vault/vaultwarden.env"
check "OIDC-Client vault in Authelia (Redirect oidc-signin, Secret als Hash)" sut "grep -q 'client_id: vault' /srv/hv/identity/authelia/configuration.yml && grep -q 'https://vault.$domain/identity/connect/oidc-signin' /srv/hv/identity/authelia/configuration.yml"
check "Port 8222 nur auf 127.0.0.1" sut "ss -Htln | awk '{print \$4}' | grep -E ':8222\$' | tr '\\n' ' ' | grep -qx '127.0.0.1:8222 '"
check "Port 8222 von außen zu" sut "! ip netns exec extern timeout 3 bash -c '</dev/tcp/192.0.2.1/8222'"
check "Container: read-only, ohne Capabilities, Speichergrenze" sut "runuser -u hv-vault -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-vault) podman inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}' havora-vault-vaultwarden | grep -q '^true ' && test \$(systemctl --user -M hv-vault@ show -P MemoryMax havora-vault-vaultwarden.service) = 268435456"
check "Zertifikat *.$domain von der ACME-CA" pc zertifikat
sut "cat /root/e2e-acme-root.pem" >"$out-root.pem"
# Nur Test: Wurzel der Test-CA in den Zertifikatsspeicher des Hosts, den der
# Container einbindet (wie eine eigene CA beim Selfhosting)
check "Wurzel der Test-CA im Host, Vaultwarden neu gestartet" sut "cp /root/e2e-acme-root.pem /usr/local/share/ca-certificates/e2e-acme.crt && update-ca-certificates >/dev/null && systemctl --user -M hv-vault@ restart havora-vault-vaultwarden.service"
check "Status ohne WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"
check "Status: Havora Passwortsafe und Einstellungen OK (Checkmk)" sut "/usr/lib/check_mk_agent/local/havora | grep -q '^0 \"Havora Passwortsafe\" - aktiv' && /usr/lib/check_mk_agent/local/havora | grep -q '^0 \"Havora Passwortsafe Einstellungen\" '"
check "Status --json: module:vault/Passwortsafe OK" sut "havora status --json | python3 -c 'import json,sys; c={x[\"id\"]: x for x in json.load(sys.stdin)[\"checks\"]}; assert c[\"module:vault/Passwortsafe\"][\"state\"] in (0, \"OK\"), c[\"module:vault/Passwortsafe\"]'"
sut "havora status" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt"
sut "systemd-run --unit=e2e-smtp-sink python3 /root/smtp-sink.py 10.77.0.1 1025 /root/smtp-sink" >/dev/null 2>&1

echo "== AD-Nutzer und 2FA (Authelia)"
check "AD-Nutzer e2e-anna, e2e-bert" id_e2e users
check "TOTP für e2e-bert (Code per Mail)" id_e2e totp-bert

echo "== Passwortsafe"
check "Erste Anmeldung per SSO (extern): Konto, Master-Passwort" ext sso e2e-bert
check "Erneute Anmeldung per SSO: Schlüssel nur mit Master-Passwort" ext sso-again e2e-bert
check "Client-Adresse im Log (192.0.2.7, über X-Forwarded-For)" sut "journalctl -q CONTAINER_NAME=havora-vault-vaultwarden --since -10min | grep -q 'logged in successfully. IP: 192.0.2.7'"
check "Registrierung und Anmeldung ohne SSO abgewiesen" ext signup
check "/admin von außen 403" ext admin-extern
check "/admin vom Server: Token, Nutzerliste, Test-Mail über das Relay" loc admin-intern
check "/admin aus dem internen Netz (10.91.0.1): 200" admin_intern_200
for _ in 1 2 3; do curl_intern -o /dev/null -d token=falsch "https://vault.$domain/admin" 2>/dev/null; done

echo "== CrowdSec"
check "Collection Dominic-Wagner/vaultwarden installiert, Erfassung eingetragen" sut "cscli collections list -o raw | grep -q '^Dominic-Wagner/vaultwarden,' && test -f /etc/crowdsec/acquis.d/havora-vault.yaml"
check "Falscher Admin-Token mit Client-Adresse im Log" sut "journalctl -q CONTAINER_NAME=havora-vault-vaultwarden --since -5min | grep -q 'Invalid admin token. IP: 10.91.0.1'"
check "Fehlversuche geparst (vaultwarden-logs)" sut "timeout 90 sh -c 'until cscli metrics show parsers | grep \" Dominic-Wagner/vaultwarden-logs \" | awk -F\"|\" \"{exit !(\\\$4+0>0)}\"; do sleep 5; done'"
# Falsche Admin-Token direkt an Vaultwarden (127.0.0.1, als Proxy vertraut)
# mit der Testadresse 192.0.2.99. Vaultwarden begrenzt /admin selbst (3
# Versuche je 5 min und Adresse, dann 429 ohne Logzeile); die 5 Versuche je
# Minute für vaultwarden-bf erreicht /admin daher nie. Geprüft wird die
# eigene Bremse und dass die Versuche bei CrowdSec ankommen.
sut "for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w '%{http_code} ' -H 'X-Forwarded-For: 192.0.2.99' -d token=falsch-\$i http://127.0.0.1:8222/admin; done" >"$out-bf.txt"
check "/admin: nach 3 Fehlversuchen 429 (Vaultwarden)" grep -q '429 ' "$out-bf.txt"
check "Fehlversuche von 192.0.2.99 im Log" sut "journalctl -q CONTAINER_NAME=havora-vault-vaultwarden --since -5min | grep -q 'Invalid admin token. IP: 192.0.2.99'"

echo "== Status mit config.json der Admin-Seite"
check "config.json ergibt WARN Passwortsafe Einstellungen" sut "printf '{\"signups_allowed\": true}' >/srv/hv/vault/data/config.json && /usr/lib/check_mk_agent/local/havora | tee /dev/stderr | grep -q '^1 \"Havora Passwortsafe Einstellungen\" .*abweichend: signups_allowed'"
check "ohne config.json wieder OK" sut "rm /srv/hv/vault/data/config.json && /usr/lib/check_mk_agent/local/havora | grep -q '^0 \"Havora Passwortsafe Einstellungen\" '"
check "Idempotenz nach den Prüfungen: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
sut "echo MESSUNG Speicher Vaultwarden: \$(systemctl --user -M hv-vault@ show -P MemoryCurrent havora-vault-vaultwarden.service) Byte" | sed 's/^/       /'

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "Vaultwarden nach Neustart aktiv (healthy)" sut "timeout 420 sh -c 'until systemctl --user -M hv-vault@ is-active -q havora-vault-vaultwarden.service; do sleep 5; done'"
check "Authelia nach Neustart aktiv" sut "timeout 420 sh -c 'until systemctl --user -M hv-identity@ is-active -q havora-identity-authelia.service; do sleep 5; done'"
check "Caddy nach Neustart aktiv" sut "timeout 300 sh -c 'until systemctl --user -M hv-proxy@ is-active -q havora-proxy-caddy.service; do sleep 5; done'"
check "Vaultwarden healthy" healthy vault vaultwarden
check "Status nach Neustart ohne WARN/CRIT" sut "! /usr/lib/check_mk_agent/local/havora | grep -v 'Havora Backup' | grep -E '^[123] '"
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
# Namespace extern ist nach dem Neustart weg: Anmeldung vom Server selbst
check "Anmeldung per SSO nach Neustart (SQLite erhalten)" loc sso-again e2e-bert

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
