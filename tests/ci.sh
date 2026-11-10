#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml python3-argon2 debhelper devscripts lintian fakeroot >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
# havora.safefs aus havora-core (>= 0.79.0) für die Tests: Klon von
# freehold-core (HAVORA_CORE_SRC; der Workflow klont main, lokal
# tests/run-in-container.sh mit HAVORA_CORE_SRC)
PYTHONPATH="${HAVORA_CORE_SRC:?HAVORA_CORE_SRC fehlt: Klon von freehold-core (havora.safefs)}" HAVORA_CORE_LIB="$HAVORA_CORE_SRC" \
	python3 -m pytest -q -p no:cacheprovider tests
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-vault_*.deb
# Platzhalter für havora-core, havora-host, havora-proxy (eigene Repos) und podman
# (der Installationstest startet keinen Container). Version ist die
# Mindestversion aus debian/control
for p in havora-core havora-host havora-proxy podman; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/podman.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-vault_*.deb >/dev/null
for f in module.yaml schema.json crowdsec/hub.txt quadlet/havora-vault-vaultwarden.container \
	templates/vaultwarden.env.j2 templates/proxy.caddy.j2 templates/acquis.yaml.j2 bin/status \
	templates/branding/user.vaultwarden.scss.hbs.j2 templates/branding/email_header.hbs.j2 bin/templates \
	vorlagen/de/email/welcome.hbs vorlagen/de/email/welcome.html.hbs; do
	test -f "/usr/share/havora/modules/vault/$f"
done
test -x /usr/share/havora/modules/vault/bin/status
test -x /usr/share/havora/modules/vault/bin/templates
test -x /usr/share/havora/modules/vault/bin/sync
test -f /usr/lib/systemd/system/havora-vault-sync.service
test -f /usr/lib/systemd/system/havora-vault-sync.timer
echo "Installationstest OK"
