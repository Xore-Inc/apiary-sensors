"""Build-time patch: drop a leftover debug print in canarytokens/queries.py.

add_canarydrop_hit ends by reading the stored record back and printing it to
stdout. Nothing uses the value or the output; the service logs through its
logger.

Exact-match replace, same convention as webhook_ssrf_allowlist_patch.py: the
build fails if upstream's text changed.
"""

import pathlib
import sys

TARGET = pathlib.Path("/srv/canarytokens/queries.py")

OLD = "    data = DB.get_db().hgetall(KEY_CANARYDROP + canarytoken.value())\n    print(data)\n"

text = TARGET.read_text()
count = text.count(OLD)
if count != 1:
    sys.exit(f"debug_print_patch: expected exactly 1 match, found {count} in {TARGET}")

TARGET.write_text(text.replace(OLD, "", 1))
