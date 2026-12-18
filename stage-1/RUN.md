# Exposure Stage 1 — Run

Python 3.12 standard library only. No third-party packages, no runtime outbound network.

## Docker

Run from this directory (`stage-1/`):

```sh
docker build -t exposure-stage1 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

State is stored on local disk under `DATA_DIR` (default `./data`, created automatically).

## Direct run (no Docker)

From this directory (`stage-1/`):

```sh
PORT=8080 DATA_DIR=./data python3 -u server.py
```

Health check:

```sh
curl -i http://127.0.0.1:8080/health
```
