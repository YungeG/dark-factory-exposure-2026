# Exposure Stage 1

From the stage-1 directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 . && docker run --name exposure-stage-1 -d -p 8080:8080 -e PORT=8080 -v exposure-stage-1-data:/data exposure-stage-1
curl -fsS http://localhost:8080/health
```

Initialize the fleet with `POST /_test/reset`. The image includes the Python runtime and uses its standard library. The service binds to all interfaces on `PORT`. SQLite stores the operation journal and retry outcomes under `/data` with WAL and synchronous FULL commits. A named volume also keeps that directory across container replacement.

The planner evaluates the net loss across all advisories for each available upgrade. It projects exposure weight through the next maintenance opportunity with two extra days for competition over capacity. The estimate uses observed exploitation, likelihood, current criticality, and the number of days past each deadline. Equal-risk targets favor the newest release. Spare slots can advance installations without introducing any known exposure.
