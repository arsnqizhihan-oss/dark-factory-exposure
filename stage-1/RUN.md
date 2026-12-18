# Exposure — Stage 1

Build and start the service (no manual setup, no outbound network needed at
run time; Python 3.12 standard library only):

```sh
docker build -t exposure-stage1 .
docker run -e PORT=8080 -p 8080:8080 exposure-stage1
```

Then `GET http://localhost:8080/health` returns `200` once the service is
ready.

State is kept in an append-only journal under `/app/data` inside the
container, so it survives a restart of the container (including a hard
kill). To keep state across container removal as well, mount a volume there,
e.g. add `-v exposure-data:/app/data` to the `docker run` command.

The service listens on `0.0.0.0:$PORT` (`PORT` defaults to 8000). The data
directory can be overridden with the `DATA_DIR` environment variable.
