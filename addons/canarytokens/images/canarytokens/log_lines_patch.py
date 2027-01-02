"""Build-time patch: the token service's output names what happened, not the data.

A line the service writes itself says what kind of request it was and how it ended. It
holds no memo, no alert address, no data of a visitor, no token and no key of one; an
error is named by its class. Request lines of the web servers, error messages in
tracebacks and what libraries report are covered by output_lines.py, which the last
entries here switch on. What the service stores, alerts and hands on is untouched.

queries.py, add_canarydrop_hit, ends by reading the stored record back and printing it.
Nothing uses the value or the output; that one is dropped.

Exact-match replace, same convention as webhook_ssrf_allowlist_patch.py: the
build fails if upstream's text changed.
"""

import pathlib
import sys

SRV = pathlib.Path("/srv")

PATCHES = [
    (
        SRV / "canarytokens/queries.py",
        "    data = DB.get_db().hgetall(KEY_CANARYDROP + canarytoken.value())\n    print(data)\n",
        "",
    ),
    (
        SRV / "frontend/app.py",
        '        log.warning(f"{bearer_str} != {authorization}")\n',
        '        log.warning("refused an AWS infra request: wrong authorization")\n',
    ),
    (
        SRV / "canarytokens/canarydrop.py",
        'f"Canarydrops cannot apply a settings change for: {setting_request}"',
        'f"Canarydrops cannot apply a settings change of type {type(setting_request).__name__}"',
    ),
    (
        SRV / "canarytokens/channel.py",
        (
            "            log.info(\n"
            '                f"Not dispatching alert for ignored IP {token_hit.src_ip} on {canarydrop.canarytoken.value()}"\n'
            "            )\n"
        ),
        '            log.info("Not dispatching an alert for an ignored IP")\n',
    ),
    (
        SRV / "canarytokens/channel.py",
        '        log.info(f"Dispatched alert: {info}")\n',
        '        log.info("Dispatch of an alert finished")\n',
    ),
    (
        SRV / "canarytokens/channel.py",
        '        log.error(f"Dispatch errored: {info}")\n',
        '        log.error(f"Dispatch of an alert failed: {info.type.__name__}")\n',
    ),
    (
        SRV / "canarytokens/switchboard.py",
        (
            "            log.warn(\n"
            '                "Token {token} is not alertable at this stage.".format(\n'
            "                    token=canarydrop.canarytoken.value(),\n"
            "                ),\n"
            "            )\n"
        ),
        '            log.warn("A token is not alertable at this stage.")\n',
    ),
    (
        SRV / "canarytokens/switchboard.py",
        (
            "                log.error(\n"
            '                    f"Output channel: {requested_output_channel} is not available. Dropping the notification for: {canarydrop.canarytoken.value()} on this channel."\n'
            "                )\n"
        ),
        (
            "                log.error(\n"
            '                    f"Output channel: {requested_output_channel} is not available. Dropping one notification."\n'
            "                )\n"
        ),
    ),
    (
        SRV / "canarytokens/queries.py",
        '        log.error(f"Failed to validate drop {canarytoken.value()}: Error: {e}")\n',
        '        log.error(f"Failed to validate a stored drop: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '    log.info(f"Saved canarydrop for token: {canarydrop.canarytoken.value()}")\n',
        '    log.info(f"Saved a canarydrop of type {canarydrop.type}")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '    log.info("Deleting canarydrop for token: {token}", token=token)\n',
        '    log.info("Deleting a canarydrop")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        (
            "            log.warn(\n"
            '                "AWS key token {token} can\'t be deleted remotely; skipping remote deletion",\n'
            "                token=token,\n"
            "            )\n"
        ),
        '            log.warn("An AWS key token can\'t be deleted remotely; skipping remote deletion")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '        log.warn(f"Invalid IP address provided for geoinfo lookup: {ip}")\n',
        '        log.warn("Invalid IP address provided for geoinfo lookup")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '            log.warn("Error getting geo ip: {err}".format(err=e))\n',
        '            log.warn(f"Error getting geo ip: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '            log.info(f"ip info error: {e}")\n',
        '            log.info(f"ip info error: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '            log.error(f"ip info error: {e}")\n',
        '            log.error(f"ip info error: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '        log.info(f"No mail at key: {KEY_MAIL_TO_SEND}:{token}:{time.timestamp()}")\n',
        '        log.info("No mail queued at this key")\n',
    ),
    (
        SRV / "canarytokens/queries.py",
        '        log.warn(f"Invalid IP address provided for TOR relay check: {ip}")\n',
        '        log.warn("Invalid IP address provided for TOR relay check")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            "    log.info(\n"
            '        f"Recovered: {list(src_data.items())} for {query_name_decoded}".replace(\n'
            '            "{", "{{"\n'
            '        ).replace("}", "}}")\n'
            "    )\n"
        ),
        '    log.info(f"Looked up a DNS query: {len(src_data)} data fields")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            "                log.debug(\n"
            '                    ("Dropping request from {src} because source port is 0").format(\n'
            "                        src=src_ip,\n"
            "                    ),\n"
            "                )\n"
        ),
        '                log.debug("Dropping a request because its source port is 0")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '            log.info("Query: {} sent {}".format(src_ip, query))\n',
        '            log.info("DNS query received")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '            log.info(f"Non-ascii query received: {query.name.name}")\n',
        '            log.info("Non-ascii DNS query received")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '        log.info(f"handling query:  {query.name}")\n',
        '        log.info("Handling a DNS query")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '            log.info(f"Query: {query.name} does not match a token.")\n',
        '            log.info("A DNS query does not match a token.")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '            log.info(f"Query: {query.name} Error: {e}")\n',
        '            log.info(f"A DNS query found no token: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '            log.error(f"Query: {query.name} failed to handle. Error: {e}")\n',
        '            log.error(f"A DNS query failed to handle: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            '                hit.src_data.get("cmd_invocation_id") == invocation_id\n'
            "                for hit in canarydrop.triggered_details.hits\n"
            "            ):\n"
            "                log.info(\n"
            '                    f"Ignoring hit on token {canarydrop.canarytoken.value()}; {invocation_id=} already seen."\n'
            "                )\n"
        ),
        (
            '                hit.src_data.get("cmd_invocation_id") == invocation_id\n'
            "                for hit in canarydrop.triggered_details.hits\n"
            "            ):\n"
            '                log.info("Ignoring a DNS hit; its invocation was already seen.")\n'
        ),
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            '                hit.src_data.get("windows_fake_fs_invocation_id") == invocation_id\n'
            "                for hit in canarydrop.triggered_details.hits\n"
            "            ):\n"
            "                log.info(\n"
            '                    f"Ignoring hit on token {canarydrop.canarytoken.value()}; {invocation_id=} already seen."\n'
            "                )\n"
        ),
        (
            '                hit.src_data.get("windows_fake_fs_invocation_id") == invocation_id\n'
            "                for hit in canarydrop.triggered_details.hits\n"
            "            ):\n"
            '                log.info("Ignoring a DNS hit; its invocation was already seen.")\n'
        ),
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            "            log.error(\n"
            '                f"Failed to add hit to token {canarydrop.canarytoken.value()}: {token_hit}"\n'
            "            )\n"
        ),
        '            log.error("Failed to add a DNS hit to a token")\n',
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        (
            "                log.info(\n"
            '                    "Token {token} hit the NX domain and is not a pdf. TokenType: {token_type}",\n'
            "                    token=canarydrop.canarytoken.value(),\n"
            "                    token_type=canarydrop.type,\n"
            "                )\n"
        ),
        (
            "                log.info(\n"
            '                    "A token hit the NX domain and is not a pdf. TokenType: {token_type}",\n'
            "                    token_type=canarydrop.type,\n"
            "                )\n"
        ),
    ),
    (
        SRV / "canarytokens/channel_dns.py",
        '        log.error(f"Error dispatching MySQL alert: {result}")\n',
        '        log.error(f"Error dispatching MySQL alert: {type(result).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            "            log.info(\n"
            '                f"HTTP {request.method} on path {request.path} did not correspond to a token. Error: {e}"\n'
            "            )\n"
        ),
        '            log.info("An HTTP request did not correspond to a token")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        '            log.info(f"Error: {e}")\n',
        '            log.info("No drop for the token of an HTTP request")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            "            log.debug(\n"
            "                f\"Received a request for token '{canarytoken.value()}' of type '{canarydrop.type}' which does not support alerting via HTTP.\"\n"
            "            )\n"
        ),
        '            log.debug(f"Token type {canarydrop.type} does not alert via HTTP.")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            "            log.critical(\n"
            '                f"Failed to parse HTTP token hit. Token: {canarydrop.canarytoken.value()} Hit Info: {hit_info} Error: {e}",\n'
            "                log_failure=Failure(e),\n"
            "            )\n"
        ),
        '            log.critical(f"Failed to parse an HTTP token hit: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        '            log.info(f"No token found in {request.path=}.")\n',
        '            log.info("No token found in an HTTP post.")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        '            log.info(f"Canarydrop not found for token {token.value()}. Error: {e}")\n',
        '            log.info("Canarydrop not found for an HTTP post.")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            "                return self.render_GET(request)\n"
            "\n"
            "            if (key := coerce_to_float(key)) and token:\n"
            "                additional_info = {\n"
            "                    k.decode(): v\n"
            "                    for k, v in request.args.items()\n"
            '                    if k.decode() not in ["key", "canarytoken", "name"]\n'
            "                }\n"
            "                queries.add_additional_info_to_hit(\n"
            "                    canarytoken=canarydrop.canarytoken,\n"
            "                    hit_time=key,\n"
            "                    additional_info={\n"
            '                        request.args[b"name"][0].decode(): additional_info\n'
            "                    },\n"
            "                )\n"
            "                self.dispatch(\n"
            "                    canarydrop=canarydrop,\n"
            "                    token_hit=canarydrop.triggered_details.hits[-1],\n"
            "                )\n"
            '                return b"success"\n'
            "            else:\n"
            "                log.info(\n"
            '                    f"Either {key=} or {token=} were falsy. Dropping this request."\n'
            "                )\n"
        ),
        (
            "                return self.render_GET(request)\n"
            "\n"
            "            if (key := coerce_to_float(key)) and token:\n"
            "                additional_info = {\n"
            "                    k.decode(): v\n"
            "                    for k, v in request.args.items()\n"
            '                    if k.decode() not in ["key", "canarytoken", "name"]\n'
            "                }\n"
            "                queries.add_additional_info_to_hit(\n"
            "                    canarytoken=canarydrop.canarytoken,\n"
            "                    hit_time=key,\n"
            "                    additional_info={\n"
            '                        request.args[b"name"][0].decode(): additional_info\n'
            "                    },\n"
            "                )\n"
            "                self.dispatch(\n"
            "                    canarydrop=canarydrop,\n"
            "                    token_hit=canarydrop.triggered_details.hits[-1],\n"
            "                )\n"
            '                return b"success"\n'
            "            else:\n"
            '                log.info("Either key or token was falsy. Dropping this request.")\n'
        ),
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            '            key = request.args.get(b"key", [None])[0]\n'
            "            if (key := coerce_to_float(key)) and token:\n"
            "                additional_info = {\n"
            "                    k.decode(): v\n"
            "                    for k, v in request.args.items()\n"
            '                    if k.decode() not in ["key", "canarytoken", "name"]\n'
            "                }\n"
            "                queries.add_additional_info_to_hit(\n"
            "                    canarytoken=canarydrop.canarytoken,\n"
            "                    hit_time=key,\n"
            "                    additional_info={\n"
            '                        request.args[b"name"][0].decode(): additional_info\n'
            "                    },\n"
            "                )\n"
            "                self.dispatch(\n"
            "                    canarydrop=canarydrop,\n"
            "                    token_hit=canarydrop.triggered_details.hits[-1],\n"
            "                )\n"
            '                return b"success"\n'
            "            else:\n"
            "                log.info(\n"
            '                    f"Either {key=} or {token=} were falsy. Dropping this request."\n'
            "                )\n"
        ),
        (
            '            key = request.args.get(b"key", [None])[0]\n'
            "            if (key := coerce_to_float(key)) and token:\n"
            "                additional_info = {\n"
            "                    k.decode(): v\n"
            "                    for k, v in request.args.items()\n"
            '                    if k.decode() not in ["key", "canarytoken", "name"]\n'
            "                }\n"
            "                queries.add_additional_info_to_hit(\n"
            "                    canarytoken=canarydrop.canarytoken,\n"
            "                    hit_time=key,\n"
            "                    additional_info={\n"
            '                        request.args[b"name"][0].decode(): additional_info\n'
            "                    },\n"
            "                )\n"
            "                self.dispatch(\n"
            "                    canarydrop=canarydrop,\n"
            "                    token_hit=canarydrop.triggered_details.hits[-1],\n"
            "                )\n"
            '                return b"success"\n'
            "            else:\n"
            '                log.info("Either key or token was falsy. Dropping this request.")\n'
        ),
    ),
    (
        SRV / "canarytokens/channel_http.py",
        (
            "                log.info(\n"
            '                    f"Ignoring AWS Credentials Report trigger for {canarytoken} with access time {token_hit.time_of_hit}"\n'
            "                )\n"
        ),
        '                log.info("Ignoring an AWS Credentials Report trigger that is not newer than the last hit")\n',
    ),
    (
        SRV / "canarytokens/channel_http.py",
        '            log.critical(f"Exception was {e}, {type(e)}")\n',
        '            log.critical(f"AWS Credentials Report trigger failed: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_input_mysql.py",
        '        log.debug("mysql data: {}", data=data)\n',
        '        log.debug("mysql data received")\n',
    ),
    (
        SRV / "canarytokens/channel_input_mysql.py",
        '            log.info(f"{e}")\n',
        '            log.info(f"MySQL request matched no token: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_input_mysql.py",
        '            log.error(f"Error in MySQL channel: {e} | Data received: {data}")\n',
        '            log.error(f"Error in MySQL channel: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_input_mysql.py",
        '        log.info(f"MySQL Query from {src_host}: {username}")\n',
        '        log.info("MySQL query received")\n',
    ),
    (
        SRV / "canarytokens/channel_input_mysql.py",
        '            log.failure(f"Error getting additional info: {e} from buf: {buf}")\n',
        '            log.error(f"Error getting additional info: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_input_smtp.py",
        (
            "        log.warn(\n"
            '            f"Received command with non-ASCII characters from {self.transport.getPeer().host}: {command!r}"\n'
            "        )\n"
        ),
        '        log.warn("Received an SMTP command with non-ASCII characters")\n',
    ),
    (
        SRV / "canarytokens/channel_input_smtp.py",
        (
            "        log.info(\n"
            '            f"New message received: {self.headers=}, {self.links=}, {self.attachments=}"\n'
            "        )\n"
        ),
        (
            "        log.info(\n"
            '            f"New message received: {len(self.headers)} headers, {len(self.links)} links, "\n'
            '            f"{len(self.attachments)} attachments"\n'
            "        )\n"
        ),
    ),
    (
        SRV / "canarytokens/channel_input_smtp.py",
        '        log.info(f"Got email from: {origin}")\n',
        '        log.info("Got an email")\n',
    ),
    (
        SRV / "canarytokens/channel_input_smtp.py",
        (
            "            log.warn(\n"
            '                "No token in recipient address: {address}".format(\n'
            "                    address=user.dest.local\n"
            "                )\n"
            "            )\n"
        ),
        '            log.warn("No token in the recipient address")\n',
    ),
    (
        SRV / "canarytokens/channel_input_smtp.py",
        '            log.error(f"Error in SMTP channel while validating To field{token}: {e}")\n',
        '            log.error(f"Error in SMTP channel while validating To field: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_input_wireguard.py",
        (
            "        log.debug(\n"
            '            f"received data: {data!r} from src: {src}".replace("{", "{{").replace(\n'
            '                "}", "}}"\n'
            "            )\n"
            "        )\n"
        ),
        '        log.debug("wireguard data received")\n',
    ),
    (
        SRV / "canarytokens/channel_input_wireguard.py",
        (
            "            log.info(\n"
            '                f"Could not find matching public key for message from {src}: {data!r}"\n'
            "            )\n"
        ),
        '            log.info("Could not find a matching public key for a wireguard message")\n',
    ),
    (
        SRV / "canarytokens/channel_input_wireguard.py",
        (
            "            log.info(\n"
            '                f"No token found for public_key {public_key.decode()} from {src}. It either does not correspond to a token, or the token was deleted."\n'
            "            )\n"
        ),
        (
            "            log.info(\n"
            '                "No token found for a wireguard public key. It either does not correspond to a token, "\n'
            '                "or the token was deleted."\n'
            "            )\n"
        ),
    ),
    (
        SRV / "canarytokens/channel_input_wireguard.py",
        (
            "            log.info(\n"
            '                f"No canarydrop found for public key {public_key.decode()}. Expected when the Canarytoken was deleted but not removed from the map, so it is being removed now."\n'
            "            )\n"
        ),
        (
            "            log.info(\n"
            '                "No canarydrop found for a wireguard public key. Expected when the Canarytoken was "\n'
            '                "deleted but not removed from the map, so it is being removed now."\n'
            "            )\n"
        ),
    ),
    (
        SRV / "canarytokens/channel_input_wireguard.py",
        '        log.debug(f"wireguard token hit: {token_hit}")\n',
        '        log.debug("wireguard token hit")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "        log.debug(\n"
            '            f"Ignored email provider error received. Disabling {self.canarydrop.canarytoken.value()}."\n'
            "        )\n"
        ),
        '        log.debug("Ignored email provider error received. Disabling the token.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "            log.info(\n"
            '                f"Email for token {self.canarydrop.canarytoken.value()} has returned too many errors, disabling it."\n'
            "            )\n"
        ),
        '            log.info("Email for a token has returned too many errors, disabling it.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        '            log.error(f"Failed to send email for token {self.alert_details.token}.")\n',
        '            log.error("Failed to send the email for a token.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "            log.error(\n"
            '                f"status code: {response.status_code}. Body: {response.body}",\n'
            "            )\n"
        ),
        '            log.error(f"status code: {response.status_code}")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "        log.error(\n"
            '            f"A sendgrid error occurred. Status code: {e.status_code} {e.to_dict}",\n'
            "        )\n"
        ),
        '        log.error(f"A sendgrid error occurred. Status code: {e.status_code}")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "            log.debug(\n"
            "                f\"Ignored mailgun error message for {email_address}: '{response.json()['message']}'\"\n"
            "            )\n"
        ),
        '            log.debug("Ignored a mailgun error message")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        (
            "            log.error(\n"
            '                f"A mailgun error occurred sending a mail to {email_address}: {e.__class__} - {e}"\n'
            "            )\n"
        ),
        '            log.error(f"A mailgun error occurred sending a mail: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_output_email.py",
        '        log.error("A smtp error occurred: %s - %s" % (e.__class__, e))\n',
        '        log.error(f"A smtp error occurred: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "            log.warn(\n"
            '                f"alert_webhook_url must start with http[s]://; url found for drop {canarydrop.canarytoken.value()}: {url}"\n'
            "            )\n"
        ),
        '            log.warn("alert_webhook_url must start with http[s]://")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "                log.info(\n"
            '                    f"Webhook for token {canarydrop.canarytoken.value()} has returned too many errors, disabling it."\n'
            "                )\n"
        ),
        '                log.info("Webhook for a token has returned too many errors, disabling it.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        '            log.info(f"Successfully sent to {alert_webhook_url}")\n',
        '            log.info("Webhook alert sent")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "            log.debug(\n"
            '                f"Failed sending request to webhook {alert_webhook_url}.",\n'
            "            )\n"
        ),
        '            log.debug("Failed sending a webhook request.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "            log.debug(\n"
            '                f"Disallowed requests to {alert_webhook_url}.",\n'
            "            )\n"
        ),
        '            log.debug("Disallowed a webhook request.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "            log.debug(\n"
            '                f"Failed connecting to webhook {alert_webhook_url}.",\n'
            "            )\n"
        ),
        '            log.debug("Failed connecting to a webhook.")\n',
    ),
    (
        SRV / "canarytokens/channel_output_webhook.py",
        (
            "            log.debug(\n"
            '                f"Broken connection when sending to webhook {alert_webhook_url}.",\n'
            "            )\n"
        ),
        '            log.debug("Broken connection when sending a webhook.")\n',
    ),
    (
        SRV / "canarytokens/tokens.py",
        (
            "            logging.error(\n"
            '                f"Cloudtrail resource type {resource_type} is missing", exc_info=True\n'
            "            )\n"
        ),
        '            logging.error("Cloudtrail resource type is missing")\n',
    ),
    (
        SRV / "canarytokens/tokens.py",
        (
            "            logging.error(\n"
            '                f"Cloudtrail event source {event_source} is missing", exc_info=True\n'
            "            )\n"
        ),
        '            logging.error("Cloudtrail event source is missing")\n',
    ),
    (
        SRV / "canarytokens/extendtoken.py",
        "        print(resp.content)\n",
        '        print(f"card provider answered with status {resp.status_code}")\n',
    ),
    (
        SRV / "canarytokens/extendtoken.py",
        '            print("Error issuing test transaction to: " + cc.id)\n',
        '            print("Error issuing a test transaction")\n',
    ),
    (
        SRV / "canarytokens/webdav.py",
        "        print(res.text)\n",
        '        print(f"webdav request answered with status {res.status_code}")\n',
    ),
    (
        SRV / "canarytokens/awskeys.py",
        (
            "        logging.error(\n"
            '            f"Hostname contains a bad character for AWS username {invalid_character_match.group(0)} ... aborting"\n'
            "        )\n"
        ),
        '        logging.error("Hostname contains a bad character for an AWS username ... aborting")\n',
    ),
    (
        SRV / "canarytokens/azure_css.py",
        (
            "            logging.error(\n"
            '                f"Unable to create OrganizationalBranding object: {res.status_code} - {res.text}"\n'
            "            )\n"
        ),
        '            logging.error(f"Unable to create OrganizationalBranding object: {res.status_code}")\n',
    ),
    (
        SRV / "canarytokens/azure_css.py",
        '        logging.error(f"Unable to add customCSS: {res.status_code} - {res.text}")\n',
        '        logging.error(f"Unable to add customCSS: {res.status_code}")\n',
    ),
    (
        SRV / "canarytokens/crowdstrikekeys.py",
        '        logging.exception(f"Failed to delete CrowdStrike CC key")\n',
        '        logging.error("Failed to delete CrowdStrike CC key")\n',
    ),
    (
        SRV / "canarytokens/aws_infra/aws_management.py",
        (
            "        logging.error(\n"
            '            " ".join(e.args)\n'
            "            if len(e.args) > 0\n"
            '            else e.response["Error"]["Message"]\n'
            '            or "ClientError occurred when fetching SSM parameter"\n'
            "        )\n"
        ),
        '        logging.error(f"An AWS client call failed: {type(e).__name__}")\n',
    ),
    (
        SRV / "canarytokens/aws_infra/data_generation.py",
        (
            "        log.warning(\n"
            '            f"Canarytoken {canarydrop.canarytoken.value()} has already reached the Gemini data generation limit."\n'
            "        )\n"
        ),
        '        log.warning("A token has already reached the Gemini data generation limit.")\n',
    ),
    (
        SRV / "canarytokens/aws_infra/operations.py",
        '        print(f"Provisioned new ingestion bus: {bus_name}")\n',
        '        print("Provisioned a new ingestion bus")\n',
    ),
    (
        SRV / "canarytokens/aws_infra/operations.py",
        '    logging.error(f"Unknown operation type {operation} for handle {handle_id}.")\n',
        '    logging.error("Unknown operation type for a handle.")\n',
    ),
    (
        SRV / "canarytokens/aws_infra/state_management.py",
        '        logging.warning("Deleted inactive AWS infra canarydrop for token %s.", canarydrop.canarytoken.value())\n',
        '        logging.warning("Deleted an inactive AWS infra canarydrop.")\n',
    ),
    (
        SRV / "frontend/app.py",
        '    log.info(f"Token generate request received: {token_request_data}")\n',
        (
            '    kind = token_request_data.get("token_type") if isinstance(token_request_data, dict) else None\n'
            "    log.info(\n"
            '        "Token generate request received: %s",\n'
            '        next((known.value for known in TokenTypes if known.value == kind), "unknown type"),\n'
            "    )\n"
        ),
    ),
    (
        SRV / "frontend/app.py",
        '        log.error(f"Error generating data choice: {str(e)}")\n',
        '        log.error(f"Error generating data choice: {type(e).__name__}")\n',
    ),
    # output_lines.py in both processes, and the switchboard's own request line.
    (
        SRV / "frontend/app.py",
        "from canarytokens.utils import get_autoescaped_env\n",
        "from canarytokens.utils import get_autoescaped_env\nfrom canarytokens import output_lines\n",
    ),
    (
        SRV / "frontend/app.py",
        'log = logging.getLogger("uvicorn")\n',
        'log = logging.getLogger("uvicorn")\noutput_lines.frontend()\n',
    ),
    (
        SRV / "switchboard/switchboard.tac",
        "log = Logger()\n",
        "from canarytokens import output_lines\n\noutput_lines.switchboard()\nlog = Logger()\n",
    ),
    (
        SRV / "canarytokens/channel_http.py",
        "from twisted.web.server import GzipEncoderFactory, Request\n",
        "from twisted.web.server import GzipEncoderFactory, Request\n\n"
        "from canarytokens.output_lines import visit_line\n",
    ),
    (
        SRV / "canarytokens/channel_http.py",
        "        self.site = server.Site(wrapped)\n",
        "        self.site = server.Site(wrapped, logFormatter=visit_line)\n",
    ),
]

for target, old, new in PATCHES:
    text = target.read_text()
    count = text.count(old)
    if count != 1:
        sys.exit(
            f"log_lines_patch: expected exactly 1 match, found {count} in {target} for {old[:60]!r}"
        )
    target.write_text(text.replace(old, new, 1))
