# camera

A loading dock's network camera: ONVIF on TCP 8899, RTSP on TCP 554. Own code.

## What it answers

- ONVIF device and media services (`/onvif/device_service`, `/onvif/media_service`): time,
  device information, capabilities, services, scopes, one profile, the stream and the still
  picture address. Anything that would change the camera is refused.
- RTSP: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, GET_PARAMETER, TEARDOWN for one MJPEG stream,
  640x352 at 5 frames a second.
- `GET /onvif/snapshot`: one picture.

The picture is drawn by the program. The maker's name and the model are made up.

## What it does not do

Media goes only inside the RTSP connection: no UDP is sent, so no address can be made to
receive what it did not ask for. No discovery by multicast, no web interface, no recording,
no physical camera. Nothing is stored, fetched, forwarded or contacted.

## Limits

8 connections for one address and 64 in all, on each of the two services. 2 plays at once for
one address and 8 in all, each at most 2 minutes. 2 GiB of media a day in all and 128 MiB of it for one address;
5 still pictures at once then 1 in 5 seconds for one address. A reader that
does not take a packet within 5 seconds is closed, and an RTSP connection ends after 10
minutes. Log: 100 lines at once then 2 a second for
one address, 1000 then 20 a second in all; the rest is counted by kind. The first 20 lines of
an address have an allowance of their own beside that.

When all 64 connections of a service are taken, the one that has been quiet longest (5 seconds
or more) makes room for an address that has a place left (`given_up`).

## What it logs

ONVIF: `onvif_request`, `stream_uri`, `snapshot_uri`, `snapshot`, `write_attempt`,
`onvif_unsupported`, `onvif_malformed`, `http_request`. RTSP: one line per method, `media`
for what a play sent (`media_none` for one that sent nothing): frames, bytes, time, why it ended and how many receiver reports came
back. Sent is not seen. A user name and password in a request's address are logged as `username`
and `password` (`auth_scheme` `url`), and the path without them. A session is one connection. An ONVIF request and a play are joined
only by the address this camera handed out (`ticket_session`), never by the source address.
