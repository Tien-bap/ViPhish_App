#!/bin/sh
# No network interfaces/routes shared with the host. Playwright uses its inherited pipe.
set -eu
: "${VIPHISH_CHROMIUM_EXECUTABLE:?Missing Chromium executable}"
exec unshare --user --map-current-user --net -- "$VIPHISH_CHROMIUM_EXECUTABLE" "$@"
