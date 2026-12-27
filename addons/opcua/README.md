# opcua

An OPC UA server on TCP 4840: the data server of a water intake, with two read-only values
(`Intake.RawWaterFlow`, a Double, and `Intake.Pump1Running`, a Boolean) in the namespace
`urn:rheinwerk:intake:process`. The protocol is [asyncua](https://github.com/FreeOpcUa/opcua-asyncio)
(LGPL-3.0-or-later, see NOTICE), installed unchanged; this add-on narrows what it answers.

## What it answers

FindServers, GetEndpoints, secure channels without security (policy None), sessions for an
anonymous identity, Browse, BrowseNext, TranslateBrowsePaths and Read. A Write is denied item by
item and reaches nothing. Every other service, subscriptions and method calls included, is answered
as not supported; so are the services that would add to the server's lists or nodes.

Discovery answers with the address the client asked at, when that is an `opc.tcp` address of port
4840 with a public address or a full host name; otherwise with the server's own name. The address
is only written back.

It opens no connection, and there is no device behind the values.

## Events

One event per request (`opcua_request`): the service, its status, the node ids and attribute ids
asked for (the first ten), the number of items and how many results were good, uncertain or bad.
A sign-in with a name is refused; the event carries the name and the password, in a field `password`,
which the dashboard hides from viewers. Written values are decoded only in requests of up to 2 KiB;
a longer Write or Call is counted, not read. A `hello` event carries the endpoint URL the
client asked for; `opcua_malformed`, `rejected`, `aborted` and `handler_error` what never became a
request.

A connection with security is refused at the secure channel, so there is no encrypted session whose
content the sensor or the network monitor would miss.

## Limits

One request 16 KiB, in one chunk or several, judged from the header before the body is read; 100
items in a request, one answer 384 KiB, five unfetched browse results a session; 64 connections in
all and 8 per source, 4 sessions per source, 1000 messages and 10 minutes a connection. A source
may keep a tenth of the server busy, half a second at once; past that its messages wait. A
connection that does not take an answer within 10 seconds is reset, and counts until it has taken it. An IPv6 /64 counts as one
source.

The log is bounded, so that a flood does not fill the disk or the search index:

- A request that signs in, reads, browses, or tries to change something is written, up to twenty an
  hour for each source, whatever else is going on.
- Every other event has a rate, per source 100 at once and then one a second, in all 1000 and then
  20 a second, and a budget of 2 GiB a day. Past the budget only the first requests are written,
  without their lists, and summaries come once an hour; one line says so.
- What is not written is counted, and written every minute and at a stop as `flood` events. A
  summary of a tracked source names the first ten changes and sign-ins among them.
- 1024 sources are tracked. Further ones are limited and counted by network.

## After a deploy

- The service is healthy and `opcua.json` is in the log folder.
- From a host that may reach the port, a stock OPC UA client lists one endpoint, reads both values
  and is refused a write; the events are in the index with the client's address.
