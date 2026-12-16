# Exposure Stage 2

From the stage-2 directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-2 . && docker run --name exposure-stage-2 -d -p 8080:8080 -e PORT=8080 -v exposure-stage-2-data:/data exposure-stage-2
curl -fsS http://localhost:8080/health
```

Initialize the fleet with `POST /_test/reset`, or restore a Stage 1 or Stage 2 export with `POST /_test/import`. Open `http://localhost:8080/dashboard` and enter the ops token to view the fleet. All dashboard assets are served locally.

SQLite stores the event journal and exact retry responses in `/data` using synchronous FULL commits. During import the service verifies stored responses against the request history, using the corresponding stage’s decision policy. The named volume persists that journal across container replacement.

The planner evaluates risk through the next maintenance opportunity, including newly opened exposures and preserved deadlines. For shared slots it scores each target across eligible deployments and recalculates its marginal benefit when another target covers some of those deployments. It prices the loss of a future escape from an advisory when no newer safe release remains. Harmless additional members can share a corrective slot. Frozen deployments and yanked targets are excluded.
