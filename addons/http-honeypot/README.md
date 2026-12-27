# sensor-http

> `stack.yml` is generated from `addon.yaml`; see [docs/addons/EXAMPLE.md](../../docs/addons/EXAMPLE.md).

The web decoy `hp-http` (`http-honeypot`) as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 19081/tcp
(container 8080) in `mode: host`. From the VPS, portbridge forwards public
8081 there with a PROXY header, and Traefik reaches it through
`socat-hp-http`. The image is the GHCR build of the same source as the
Compose service (`addons/http-honeypot/images/http-honeypot`), pinned by digest
from the `image-digests` manifest of Containers run 46648028479 (`main`
3d3cbf94, the int-narrowing and CR/LF header fixes of APIARY-4215/#4217). The
`sensor-api-honeypot` stack runs the same image and is pinned to the same
digest; bump both together.

## Check after a deploy

- the task runs on `supermicro`, `healthy`;
- a request through the VPS (public 8081, `portbridge` → `10.8.0.2:19081`)
  appears in `honeypot-v2` with a public `honeypot.src_ip`;
- from the LAN, `nmap -Pn -p 19081 <homeserver LAN address>` is
  `filtered`, and the guard's LOG/DROP counters for 19081 increase.

## Lab mode (not part of the decoy)

For comparing sets of web pages (APIARY-4470) the image source can be built with
`go build -tags lab`. Such a build serves one folder of static pages accepted
beforehand, with `LAB_FIXTURE_DIR` and `LAB_FIXTURE_SHA256`, and keeps a small
table of made-up sessions and of the buttons each source address pressed (a
page that depends on a button is one of the accepted files; nothing a visitor
sends is served); classifying and logging stay the sensor's own. It does not
start if the folder is not the accepted one. The image that is built and
deployed has no `lab` tag and none of this.

- `tools/http_fixture.py` renders a folder from one template per kind of page
  and the records (written by an already installed model, or by hand): every
  page a visitor can reach is made beforehand, so records of one kind look alike.
  It validates the folder: no scripts, outside addresses or real data, and no
  template that adds text of its own to a record page. It also refuses a set
  whose loans do not last the period its rules page states, whose loan numbers
  leave gaps, with an empty box, without a heading on the sign-in page, or where
  the loan number is not the link; earlier returned loans have their own list.
- `tools/fixture_review.py` replays the tasks against a running lab build,
  writes a blind review kit and counts the locked answers.
- `addons/http-honeypot/images/http-honeypot/testdata/lab-fixture` is a small
  neutral fixture for the tests. Sets that are compared are not stored here.
