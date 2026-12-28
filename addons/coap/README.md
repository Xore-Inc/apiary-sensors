# coap

A room's temperature and humidity sensor on UDP 5683 (CoAP, RFC 7252). Own code.

## What it answers

- `GET /.well-known/core`: the list `</temp>,</hum>`.
- `GET /temp`, `GET /hum`: a simulated reading that moves slowly over the day.
- A ping: a reset. Anything else: 4.04, 4.05 for a write, 4.06, 4.02 or 5.05 as fits.

## What it does not do

No Observe, no multicast, no blocks, no writes that change anything. Nothing is looked up,
fetched, forwarded or contacted. Acknowledgements, resets and responses are never answered.

## Limits

A UDP source address can be forged, so no reply is ever larger than the datagram it answers
(checked at the one place that sends; the resource names are chosen so that the shortest
requests still get whole answers). Replies: 5 a second for one address (an IPv6 /64), 50 in all.
One datagram is handled at a time; message IDs are remembered for 4096 exchanges.
Log: 60 lines at once then 1 a second for one address, 600 then 20 a second in all; the rest is
counted by kind in one `flood` line a minute. Files are set aside at 32 MiB and eight are kept.

With `RELAY_PEER` set, only that address and the health check are heard. Behind the relay every
datagram has its address, so shares are by address
and port there. The relay gives each real
visitor a share of its own (`UDP_SOURCE_LIMIT_PORTS`, APIARY#5498).

## What it logs

One line per exchange: `discovery`, `read`, `not_found`, `write_attempt`, `read_refused`,
`bad_option`, `proxy_attempt`, `ping`, `duplicate` (the same datagram again within its lifetime,
with `repeat_of`), `malformed`, `not_coap`, `unexpected`. Address, port, a session for that pair,
message type and ID, token, path, query, request and reply size; of a body only its size and
SHA-256.
