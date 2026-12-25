# Signal+ push gateway (`signalplus-push`)

[![CI](https://github.com/suhrmann/SignalPlus-Push/actions/workflows/ci.yml/badge.svg)](https://github.com/suhrmann/SignalPlus-Push/actions/workflows/ci.yml)

Push for **Signal+**, a third-party iOS build of Signal. Together with an unmodified
[MollySocket](https://github.com/mollyim/mollysocket), it wakes the app through APNs as soon as a
message arrives, without reading anything.

## Why

Signal's server sends APNs pushes only to Signal's own app (its bundle ID and APNs key). A build
with a different bundle ID never gets woken up. It only sees new messages when it is opened or
iOS happens to run it in the background.

Molly, the Android fork, has the same problem without Google push. MollySocket solves it there:
it holds a websocket to Signal as an extra linked device and posts to a UnifiedPush endpoint
whenever an urgent message arrives. This service is that endpoint for iOS. It turns each post
into an APNs push.

## How it works

```mermaid
flowchart LR
    contact(["Contact sends a message"]) -- "one encrypted copy per device" --> q1 & qn

    subgraph signal[Signal server]
        q1@{ shape: h-cyl, label: "Message queue #1: your iPhone" }
        qn@{ shape: h-cyl, label: "Message queue #2: Signal+ Push device" }
    end

    subgraph host[Your push server]
        molly[MollySocket]
        gateway[Signal+ Push]
    end

    subgraph iphone[Your iPhone]
        wake["Signal+ wakes up in the background"]
        notification(["Notification with the message"])
    end

    qn -- "new message waiting" --> molly
    molly -- "new message!" --> gateway
    gateway -- "wake up Signal+<br>(no message content)" --> apns[["Apple Push Notification service (APNs)"]]
    apns -- "push" --> wake
    wake -- "fetches and decrypts" --> q1
    wake --> notification
```

1. **A push device.** The app links an extra device to its own account. Senders encrypt every
   message for every device, so this device's queue gets a copy of each one. The copy is
   encrypted for keys nobody on the server has.
2. **Registration.** The app calls `PUT /v1/registration` on this gateway with the push device's
   credentials and its APNs token. The gateway assigns the account a random endpoint
   `http://signalplus-push:8031/up/<id>`. It passes the credentials and that endpoint on to
   MollySocket, and keeps only the APNs token and a hash of the password.
3. **MollySocket** connects to Signal with those credentials. It acknowledges every message on
   the push device's queue and posts `{"urgent":true}` to the endpoint for each urgent message,
   at most once per second.
4. **The gateway** sends the payload Signal's own server sends:
   `{"aps":{"alert":{"loc-key":"APN_Message"},"mutable-content":1,"sound":"default"}}`.
   iOS starts the app's Notification Service Extension (`SignalNSE`). It fetches and decrypts
   everything queued for the phone and replaces the alert with the real notification. If the
   extension cannot run, iOS shows the localized "You may have new messages". Undelivered pushes
   collapse into one (`apns-collapse-id`).

MollySocket also posts `{"test":true}` when it accepts a registration; the gateway records it
without pushing. It posts `{"code":4409}` when Signal reports the push device connected
elsewhere; the gateway logs it.

## Deploying (Docker Compose)

Requirements: a server with Docker Compose, a domain pointing to it, and ports 80 and 443 open.
Caddy gets the TLS certificate from Let's Encrypt. The gateway image comes from GHCR (see
[Releasing](#releasing)); to run your own build instead, tag it with the same name first:
`docker build -t ghcr.io/suhrmann/signalplus-push:0.3 .` (in a clone of this repo).

Setup on the server: [deploy/README.md](deploy/README.md). It downloads only the Compose file and
config templates, without cloning the repo.

| Service | Image | Reachable from |
|---|---|---|
| `caddy` | `caddy:2` | internet, ports 80/443; forwards only `/v1/*` and `/health` |
| `signalplus-push` | `ghcr.io/suhrmann/signalplus-push:0.3` (distroless, non-root) | Caddy (8030), MollySocket (8031) |
| `mollysocket` | `ghcr.io/mollyim/mollysocket:1`, unmodified | the gateway only |

MollySocket and the gateway's push port are on internal networks. MollySocket is restricted to
pushing only to the gateway (`MOLLY_ALLOWED_ENDPOINTS`). Data lives in named volumes
(`gateway-data`, `mollysocket-data`, `caddy-data`).

**Behind an existing Traefik:** `compose.traefik.yaml` is the same stack without Caddy: Traefik
routes `/v1/*` and `/health` for `PUSH_DOMAIN` to the gateway. On the server it is saved as
`compose.yaml` (see [deploy/README.md](deploy/README.md#traefik-stack)); adjust the Traefik network,
entrypoint and certresolver names in it.

Behind another reverse proxy, delete the `caddy` service, publish the app API locally
(`ports: ["127.0.0.1:8030:8030"]` on `signalplus-push`) and proxy your domain to it.

**APNs key:** developer.apple.com → Certificates, IDs & Profiles → Keys, with "Apple Push
Notifications service" enabled. One key works for all of the team's apps and both environments.
`topic` is the app's bundle identifier.

**Operations:**

```sh
docker compose logs -f signalplus-push mollysocket
docker compose exec signalplus-push signalplus-push list
docker compose exec signalplus-push signalplus-push test-push <aci>
docker compose exec signalplus-push signalplus-push remove <aci>
docker compose exec mollysocket mollysocket connection list
docker compose exec mollysocket mollysocket connection remove <aci>
docker compose pull && docker compose up -d                         # update
```

## Security

- **Nobody on the server can read messages.** Neither service has the account's identity or
  session keys.
- **MollySocket stores the push device's password in plain text** (in `mollysocket-data`). A
  linked device's credentials carry account-level rights, for example to change settings or
  unlink devices. Whoever runs or breaks into the server could use them. Run it on a server you
  control.
- **The gateway stores no password**, only a SHA-256 hash to authenticate the app's later
  requests, plus the APNs token.
- **Registration needs `registration.token`** (sent as `X-Registration-Token`). MollySocket does
  not check credentials when it accepts them, so without this token anyone could make the server
  open connections. Also set `MOLLY_ALLOWED_UUIDS` and `registration.allowed_accounts` to your
  ACI.
- **The primary device's credentials (device 1) are refused.**

## HTTP API (for the app)

Every call authenticates with the push device's credentials as HTTP Basic auth:
`<aci>.<deviceId>:<password>`. `PUT` also needs `X-Registration-Token`.

| Method and path | Purpose |
|---|---|
| `PUT /v1/registration` | Create or update. Body: `{"apns_token": "<hex>", "apns_environment": "sandbox" \| "production", "send_test_push": false, "apns_voip_token": "<hex>"}`. `apns_voip_token` (PushKit) is optional; leaving it out clears a stored one. Registers with MollySocket and answers with the state, `ping_received` (MollySocket's test push arrived) and, if requested, `test_push` (the APNs outcome). |
| `GET /v1/registration` | `state` (`active`, `apns_unregistered`), `last_push_at`, `last_ping_at` |
| `DELETE /v1/registration` | Forget the endpoint. On its next push MollySocket gets 404 and disables the connection. Unlink the push device afterwards. |
| `POST /v1/call` | Wake the app for an incoming call, see below. Body: `{"payload": {"CallMessageRelayPayload": "<UUID>"}}`. Answers `202 {"status": "sent"}`. |
| `GET /v1/info` | `{"service", "version", "features": ["call_wake"]}`. The app sends `apns_voip_token` and uses `/v1/call` only if `features` lists `call_wake`. |
| `GET /health` | Liveness |

Errors come back as `{"error": "<code>"}`:

| Status | Codes |
|---|---|
| 400 | `invalid_aci`, `primary_device_not_allowed`, `invalid_apns_token`, `invalid_apns_voip_token`, `invalid_payload` |
| 401 | `missing_credentials`, `invalid_registration_token` |
| 403 | `account_not_allowed` (gateway or MollySocket) |
| 404 | `not_registered` |
| 409 | `mollysocket_connection_disabled`: MollySocket disabled these credentials earlier, because Signal refused them or the device was unlinked. Link a new push device. `no_voip_token` (`/v1/call` without a stored VoIP token). |
| 410 | `voip_token_unregistered`: APNs rejected the VoIP token; the gateway cleared it. |
| 422 | `invalid_request`: the body is not the expected JSON (unknown field or value). |
| 429 | `rate_limited`: more than 10 calls per minute. |
| 502 | `mollysocket_unavailable`, `mollysocket_rejects_endpoint` (`endpoint_base` not in `MOLLY_ALLOWED_ENDPOINTS`), `mollysocket_error`, `apns_error` |

If MollySocket refuses, the gateway rolls back to the previous registration.

The `PUT` is idempotent: the app should call it on every launch and whenever its APNs token
changes. `apns_environment` must match how the app was signed: `sandbox` (or `development`, as in the
`aps-environment` entitlement) for development builds
from Xcode, `production` for TestFlight, App Store and ad-hoc builds.

### Incoming calls (`POST /v1/call`)

A call offer arrives like any message, so the normal wake-up starts the notification extension.
Official Signal then hands the call to the app with `reportNewIncomingVoIPPushPayload`, which needs
an entitlement Apple grants only on request. Without it, the extension asks the gateway instead:

```mermaid
flowchart LR
    nse["Signal+ wakes up in the background:<br>it's a call"] -- "POST /v1/call" --> gateway[Signal+ Push]
    gateway -- "VoIP push" --> apns[["Apple Push Notification service (APNs)"]]
    apns -- "starts Signal+" --> ring(["Incoming call rings"])
```

The gateway can't send VoIP pushes on its own: iOS requires every VoIP push to end in a call screen,
and only the extension can tell calls from texts.

- The push goes to the stored `apns_voip_token` with `apns-push-type: voip`, topic
  `<apns.topic>.voip`, priority 10, `apns-expiration: 0` (now or never) and no collapse id.
- Its body is the payload as top-level JSON, without `aps`: `{"CallMessageRelayPayload": "<UUID>"}`.
  The UUID is random and only points to the call offer the extension stored for the app.
- The same `.p8` key and APNs environment as the message wake-ups. The key must be allowed to send
  to the `.voip` topic.
- At most 10 calls per minute per registration, so a misbehaving client cannot get the app
  throttled by iOS.

### MollySocket behaviour to know

- MollySocket treats an endpoint answering 403, 404 or 410 as gone and disables the connection
  for good. The gateway therefore answers 404 only for unknown endpoints. A dead APNs token gets
  202: the endpoint becomes `apns_unregistered`, MollySocket keeps the connection, and the app's
  next `PUT` with a new token revives it.
- Disabled connections come back only with new credentials (a newly linked push device). The
  alternative is `mollysocket connection remove <aci>`.
- New credentials while the old ones still work give `mollysocket_error`. Remove the old
  connection in MollySocket first.

## What the app needs to do

This repository is the server half. Signal+ needs on its side:

1. **Push capability.** Give the main app the `aps-environment` entitlement and register for
   remote notifications. Signal-iOS already does both.
2. **Create the push device.** Once, the app links an extra device ("Signal+ Push") to its own
   account, the way Molly creates MollySocket's device. Not verified yet: the linking endpoints
   and the pre-keys Signal's server requires (see Signal-Server's `DeviceController` and the
   linking code in SignalServiceKit). The app keeps the device ID and its random password in the
   keychain and never uses that device to send.
3. **Register.** `PUT /v1/registration` on every launch, when the token changes, and from a
   settings screen with `send_test_push`.
4. **Turn off.** `DELETE /v1/registration`, then unlink the push device
   (`DELETE /v1/devices/<id>`).

The NSE needs no changes: it already fetches on every `mutable-content` push.

## Running without Docker

```sh
cp signalplus-push.example.toml signalplus-push.toml   # fill in
cargo run --release                                     # = serve
```

Run MollySocket next to it with `allowed_endpoints = ["http://127.0.0.1:8031"]`. Pass the config
with `-c` or `SIGNALPLUS_PUSH_CONFIG`, and set log levels with `RUST_LOG`
(`signalplus_push=debug` logs every push).

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI (`.github/workflows/ci.yml`) runs these checks and a Docker build on every push and pull request.

### Releasing

Set `version` in `Cargo.toml`, commit, then push a matching tag:

```sh
git tag -a v0.3.0 -m v0.3.0 && git push origin v0.3.0
```

`.github/workflows/release.yml` checks the tag against `Cargo.toml`, runs the tests, pushes a
multi-arch image (amd64, arm64) to `ghcr.io/suhrmann/signalplus-push` with the tags `0.3.0`, `0.3` and
`latest`, and creates a GitHub release with generated notes. Tags with a suffix (`v0.3.0-rc.1`)
become pre-releases.

For a new minor or major version, also raise the image tag in `deploy/compose.yaml` and
`deploy/compose.traefik.yaml`.

MollySocket is AGPL-3.0. It runs unmodified in its own container, and this gateway only talks to
it over HTTP.
