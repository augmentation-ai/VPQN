#!/usr/bin/env bash
# Fails if the committed tree (HEAD) holds anything that must not be published: key material,
# e-mail addresses, IPv4 addresses outside the lab/documentation ranges, private names
# (PUBLIC_SCAN_DENY) or product names (PRODUCT_DENY). Both lists live outside the repo.
# Reports file:line and the rule only. See scripts/scan.py; scripts/preship.sh runs it with history too.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
python3 -I scripts/scan.py tree HEAD && echo "PUBLIC-SCAN: clean"
