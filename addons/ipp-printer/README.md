# ipp-printer

The office printer of the PJL service on 9100, answering network printing (IPP, RFC 8010 and
8011) on TCP 631. Own code; see NOTICE for the project that gave the idea.

## What it answers

Get-Printer-Attributes, Validate-Job, Print-Job, Create-Job, Send-Document, Cancel-Job,
Get-Job-Attributes and Get-Jobs. Every other operation is answered as not supported. Job
attributes it does not act on are ignored and named in the reply (RFC 8011 section 4.1.7). A visitor
sees only the jobs sent from the same address. Jobs live in memory and are gone at a restart.

Model, serial number and firmware are those of the PJL service of Dionaea; a test in
`personas/tests` holds them together. The printer UUID is made on the first start and kept beside the log.

## What it does not do

It prints, stores, runs, fetches and forwards nothing. A document is read once to count and hash
it. An address in a request (Print-URI, Send-URI) is logged and never contacted.

## Limits

Headers 16 KiB, attributes 64 KiB and 512 entries, one request body 32 MiB (refused from the
declared length before anything is read), 30 s for a request to start, 60 s to arrive, 3 minutes
per connection, 40 requests per connection, 8 connections per address and 200 in all.
A connection that does not take its answers within 10 s is reset, and counts until it has them.
An IPv6 /64 counts as one address.

The log is bounded, so that a flood does not fill the disk or the search index:

- A print (an event with a received document or an address to fetch) is written, up to five an
  hour for each address, whatever else is going on. Further prints of that address are named in
  its summary: size, checksum, name and address for ten of them (those with an address to fetch
  first), the checksum for up to forty more.
- Every other event has a rate, per address 100 at once and then one a second, in all 1000 and
  then 20 a second, and a budget of 2 GiB a day. Past the budget only first prints are written,
  without the attribute list, and summaries come once an hour; one line says so.
- What is not written is counted and written every minute, and at a stop, as `flood` events:
  `suppressed`, the operations counted and, for a tracked address, the prints above. A summary by
  network only counts.
- The program tracks 1024 addresses. Further ones are limited by network, written with their
  address while that lasts and then counted by network (`src_net`, with the last address seen as
  `last_src_ip`). With more sources at once than it tracks, some visitors may be left only as
  numbers per network.

A line is at most 16 KiB. The program keeps the eight newest set-aside log files and removes older
ones. Job numbers and the printer's UUID are kept beside the log, so a restart goes on where it
was.

## What it logs

One line per operation: the visitor's address and port, the session (one per connection),
operation, request id, the HTTP status and, separately, the IPP status, the client program, the printer address asked for, user, job and
document names, format, document size and SHA-256, and every attribute of the request as
`name=value` (64 entries of 256 bytes at most). Also one line for a connection that asked for
nothing, for a request that is not IPP and for a broken one. A request that got no reply carries
no status: its outcome is unknown. Request and reply are one record, so a repeated request id
never pairs with another request's reply.

## After a deploy

- The service is healthy and `ipptool -t ipp://<host>:<port>/ipp/print get-printer-attributes.test`
  from the relay passes.
- One event with `event.sensor: ipp-printer` per request, with the sender's address.
- A test print leaves a size and a checksum and no file.
