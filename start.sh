#!/bin/sh
set -eu
cd "$(dirname "$0")"
test -x .venv/bin/python || python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check -r requirements.txt -c constraints.txt
exec .venv/bin/python -m missing_alert serve --open
