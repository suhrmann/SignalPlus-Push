# Deploy

Two stacks. Both run the released gateway image and MollySocket. Choose one.

## Caddy stack

Simple, standalone stack with its own Caddy and Let's Encrypt. Needs free ports `:80` and `:443`.

```sh
mkdir -p signalplus-push/config && cd signalplus-push

# Download service stack
wget https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/compose.yaml
wget https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/Caddyfile

# Download Settings: domain (.env) and gateway config, from the templates
wget -O .env https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/.env.example
wget -O config/signalplus-push.toml https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/config/signalplus-push.toml.example

# Apple Push Notification service (APNs) key from developer.apple.com
cp /path/to/AuthKey_XXXXXXXXXX.p8 config/

# Edit .env (PUSH_DOMAIN) and config/signalplus-push.toml (APNs key, topic, token)

# Readable only by the gateway (runs as uid 65532), not by other users on the host
sudo chown -R 65532:65532 config && sudo chmod 600 config/*

docker compose up -d
```

## Traefik stack

For a server where Traefik already runs. Adjust the Traefik network, entrypoint and certresolver in
`compose.yaml`.

```sh
mkdir -p signalplus-push/config && cd signalplus-push

# Download service stack
wget -O compose.yaml https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/compose.traefik.yaml

# Download .env and gateway config
wget -O .env https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/.env.example
wget -O config/signalplus-push.toml https://raw.githubusercontent.com/suhrmann/SignalPlus-Push/main/deploy/config/signalplus-push.toml.example

# Apple Push Notification service (APNs) key from developer.apple.com
cp /path/to/AuthKey_XXXXXXXXXX.p8 config/

# Edit 
# - compose.yaml (Traefik names) 
# - .env (PUSH_DOMAIN) 
# - config/signalplus-push.toml (APNs key, topic, token)

# Readable only by the gateway (runs as uid 65532), not by other users on the host
sudo chown -R 65532:65532 config && sudo chmod 600 config/*

docker compose up -d
```

## Update

```sh
docker compose pull && docker compose up -d
```

Details: [../README.md](../README.md#deploying-docker-compose).
