"""Build-time patch: the token service's output names what happened, not the data.

1. canarytokens/queries.py, add_canarydrop_hit: ends by reading the stored
   record back and printing it. Nothing uses the value or the output; dropped.
2. frontend/app.py, authorize_aws_infra: the warning on a refused request
   quotes both header values; it now says only that the request was refused.
3. canarytokens/canarydrop.py: the error for a settings change no case handles
   quotes the whole request; it now names the request's type.

Exact-match replace, same convention as webhook_ssrf_allowlist_patch.py: the
build fails if upstream's text changed.
"""

import pathlib
import sys

PATCHES = [
    (
        pathlib.Path("/srv/canarytokens/queries.py"),
        "    data = DB.get_db().hgetall(KEY_CANARYDROP + canarytoken.value())\n    print(data)\n",
        "",
    ),
    (
        pathlib.Path("/srv/frontend/app.py"),
        '        log.warning(f"{bearer_str} != {authorization}")\n',
        '        log.warning("refused an AWS infra request: wrong authorization")\n',
    ),
    (
        pathlib.Path("/srv/canarytokens/canarydrop.py"),
        'f"Canarydrops cannot apply a settings change for: {setting_request}"',
        'f"Canarydrops cannot apply a settings change of type {type(setting_request).__name__}"',
    ),
]

for target, old, new in PATCHES:
    text = target.read_text()
    count = text.count(old)
    if count != 1:
        sys.exit(f"log_lines_patch: expected exactly 1 match, found {count} in {target}")
    target.write_text(text.replace(old, new, 1))
