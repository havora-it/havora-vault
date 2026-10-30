#!/bin/sh
# Eingabe für tests/vm/run-e2e.sh zusammenstellen (lokal, mit podman):
# Pakete aus den Repos bauen (debian:trixie), Testdateien dazulegen.
#
# Aufruf: eingabe.sh <arbeitsbereich> <ziel>
#   <arbeitsbereich>: Verzeichnis mit freehold-core, freehold-firewall,
#     freehold-crowdsec, freehold-proxy, freehold-identity, freehold-vm
#     (Git-Repos); gebaut wird je REF_<REPO> (Standard origin/main), dieses
#     Repo im aktuellen Stand
#   REF_CORE, REF_FIREWALL, REF_CROWDSEC, REF_PROXY, REF_IDENTITY, REF_VM:
#     andere Stände
set -eu
ws=$(cd "$1" && pwd)
out=$2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {
	name=$1
	src=$2
	mkdir -p "$work/$name"
	podman run --rm -v "$src:/src:ro,Z" -v "$work/$name:/out:Z" docker.io/library/debian:trixie sh -c '
		set -e
		apt-get update -qq >/dev/null
		DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends build-essential debhelper fakeroot dh-python python3 >/dev/null
		cp -a /src /b && cd /b && dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }; cp ../*.deb /out/'
	cp "$work/$name"/*.deb "$out/"
}

export_ref() {
	dir=$1
	ref=$2
	mkdir -p "$work/src-$(basename "$dir")"
	git -C "$dir" archive "$ref" | tar -x -C "$work/src-$(basename "$dir")"
	echo "$work/src-$(basename "$dir")"
}

rm -f "$out"/*.deb
build core "$(export_ref "$ws/freehold-core" "${REF_CORE:-origin/main}")"
build firewall "$(export_ref "$ws/freehold-firewall" "${REF_FIREWALL:-origin/main}")"
cs=$(export_ref "$ws/freehold-crowdsec" "${REF_CROWDSEC:-origin/main}")
build crowdsec "$cs"
proxy=$(export_ref "$ws/freehold-proxy" "${REF_PROXY:-origin/main}")
build proxy "$proxy"
identity=$(export_ref "$ws/freehold-identity" "${REF_IDENTITY:-origin/main}")
build identity "$identity"
build vault "$repo"
vm=$(export_ref "$ws/freehold-vm" "${REF_VM:-origin/main}")
cp "$vm/proxmox/sut-prepare.sh" "$vm/proxmox/bashclub-os-sut.sh" "$out/"
# Paketquelle von crowdsec (wie bei havora-proxy)
cp "$cs/upstream/apt-source.sh" "$out/crowdsec-apt-source.sh"
if [ -f "$cs/share/keyrings/havora-thirdparty.asc" ]; then
	cp "$cs/share/keyrings/havora-thirdparty.asc" "$out/"
else
	cp "$cs/upstream/crowdsec-packagecloud.asc" "$out/havora-thirdparty.asc"
fi
# Testnetz (Pebble, Knot, Namespace extern) aus havora-proxy, AD-Nutzer,
# TOTP und Test-SMTP aus havora-identity
cp "$proxy/tests/vm/checks.sh" "$proxy/tests/vm/backend.py" "$out/"
cp "$identity/tests/vm/identity-e2e.py" "$identity/tests/vm/smtp-sink.py" "$out/"
cp "$here/havora.yaml" "$here/vault-e2e.py" "$out/"
ls "$out"
