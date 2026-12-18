# Exposure Stage 2 — Run

Python 3.12 standard library only. No third-party packages and no runtime outbound network. The operations dashboard at `/dashboard` is self-contained and loads no external assets.

## Docker (recommended)

Run from this directory (`stage-2/`). The image stores durable state under `DATA_DIR=/data`, declared as a Docker volume, so state survives restarts of the container, including a SIGKILL of the service process.

Build the image without any manual setup:

```sh
docker build -t exposure-stage2 .
```

Start the service in the background with durable state (replace `8080` with any free host port; the service listens on `0.0.0.0:$PORT` inside the container):

```sh
docker run -d --name exposure-stage2 -p 8080:8080 -e PORT=8080 exposure-stage2
```

Health and dashboard checks:

```sh
curl -i http://127.0.0.1:8080/health
curl -i http://127.0.0.1:8080/dashboard
```

Restart the same container and keep its accepted state (including after SIGKILL / daemon kill):

```sh
docker stop exposure-stage2
docker start exposure-stage2
curl -i http://127.0.0.1:8080/health
```

Or mount an explicit named volume and recreate the container freely:

```sh
docker rm -f exposure-stage2
docker run -d --name exposure-stage2 -p 8080:8080 -e PORT=8080 -v exposure-stage2-data:/data exposure-stage2
```

One-shot foreground run (removes the container when it exits; use a named volume if state must outlive it):

```sh
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage2
```

No runtime environment variables beyond `PORT` (default `8080`) and `DATA_DIR` (default `/data` in the image, `./data` for a direct run) are required. `DATA_DIR` is created automatically.

## Direct run (no Docker)

From this directory (`stage-2/`):

```sh
PORT=8080 DATA_DIR=./data python3 -u server.py
```

Health and dashboard checks:

```sh
curl -i http://127.0.0.1:8080/health
curl -i http://127.0.0.1:8080/dashboard
```

## State transfer endpoints

- `GET /_test/export` returns the full self-describing Stage 2 state document.
- `POST /_test/import` restores a document produced by this service's export or by a Stage 1 service export (atomic; invalid documents return `422` and change nothing).
- `POST /_test/reset` replaces all state with the supplied teams/deployments/tokens topology.
