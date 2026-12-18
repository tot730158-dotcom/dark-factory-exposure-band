# Exposure Stage 1 — Run

Python 3.12 standard library only. No third-party packages, no runtime outbound network.

## Docker (recommended)

Run from this directory (`stage-1/`). The image stores durable state under `DATA_DIR=/data`, declared as a Docker volume, so state survives restarts of the container.

Build the image without any manual setup:

```sh
docker build -t exposure-stage1 .
```

Start the service in the background with durable state (replace `8080` with any free host port; the service listens on `0.0.0.0:$PORT` inside the container):

```sh
docker run -d --name exposure -p 8080:8080 -e PORT=8080 exposure-stage1
```

Health check:

```sh
curl -i http://127.0.0.1:8080/health
```

Restart the same container and keep its accepted state (including after SIGKILL / daemon kill):

```sh
docker stop exposure
docker start exposure
curl -i http://127.0.0.1:8080/health
```

Or mount an explicit named volume and recreate the container freely:

```sh
docker rm -f exposure
docker run -d --name exposure -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage1
```

One-shot foreground run (removes the container when it exits; use a named volume if state must outlive the container):

```sh
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

No runtime environment variables beyond `PORT` (default `8080`) and `DATA_DIR` (default `/data` in the image, `./data` for a direct run) are required. `DATA_DIR` is created automatically.

## Direct run (no Docker)

From this directory (`stage-1/`):

```sh
PORT=8080 DATA_DIR=./data python3 -u server.py
```

Health check:

```sh
curl -i http://127.0.0.1:8080/health
```

## State transfer endpoints

- `GET /_test/export` returns the full self-describing state document.
- `POST /_test/import` restores a document produced by export (atomic; invalid documents return `422` and change nothing).
- `POST /_test/reset` replaces all state with the supplied teams/deployments/tokens topology.
