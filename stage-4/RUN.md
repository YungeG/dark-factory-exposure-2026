# Exposure Stage 4

From the stage-4 directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . && docker run --name exposure-stage-4 -d -p 8080:8080 -e PORT=8080 -v exposure-stage-4-data:/data exposure-stage-4
curl -fsS http://localhost:8080/health
```

Initialize the fleet with `POST /_test/reset`, or restore a Stage 1 through Stage 4 export with `POST /_test/import`. Open `http://localhost:8080/dashboard` and enter the ops token to view the fleet. All dashboard assets are served locally.

SQLite stores the event journal and exact retry responses in `/data` using synchronous FULL commits. During import the service validates stored responses against the request history. Repeated canonical inventory entries share validation work across scans. For large portable imports, two processes verify contiguous parts of the journal. The service rebuilds history from all events and waits for both checks before the SQLite commit. Each image creates an Ed25519 signing key at build time. Its signature covers the complete native journal, including every decision and earlier input. A service running the same image verifies the signature before rebuilding the authenticated native state from its committed events. It keeps the original frame for each retry response. Unsigned journals, journals signed by a different image, and all earlier-stage decisions are checked by running the corresponding historical policy. For early Stage 3 plans, whose journal omitted intermediate restore events, verification checks the recorded plan against the scan orders that producer could have reached across the fleet. The named volume persists that journal across container replacement.

The planner evaluates risk through the next maintenance opportunity, including newly opened exposures and preserved deadlines. For shared slots it scores each target across eligible deployments and recalculates its marginal benefit when another target covers some of those deployments. It prices the loss of a future escape from an advisory when no newer safe release remains. Harmless additional members can share a corrective slot. Frozen deployments and yanked targets are excluded. For large fleets with one candidate per installation, the planner keeps slot bids across plan days and updates them when inventory, catalog, maintenance opportunities or exposure deadlines change.

Release requirements use same-ecosystem version ranges. For connected packages the planner ranks corrective targets by the benefit and shared slot cost of compatible prerequisite bundles. Recent slot budgets estimate how often a coordinated move can fit. On small components it also considers which future fixes remain reachable after a bundle. It searches newer releases at both ends of each violated edge and counts shared slots across deployments.

Use `as_of` on the deployment, exposure, or summary endpoint for end-of-day state. A Stage 1 or Stage 2 transfer starts historical reads at the imported highest accepted day. Native journal recovery rebuilds deployment history and the original transfer floor. Exposure rows include the names of the installed top-level packages that reach the vulnerable package.

Stage 4 orders inventory and advisory coverage by effective day and acceptance sequence. A scanner can correct the preceding 14 days. Non-scan writes still use the monotonic fleet clock. Amendments change ranges or severity, withdrawal ends coverage, and an exploitation flag may include its effective `since` day. Teams and ops can accept a deployment's exposure through an inclusive end day. Acceptance suppresses overdue status and risk. Plans use observed inventory, so a failed upgrade leaves the deployment on the last scanned release.

Use `as_of` alone for today's reconstruction of an earlier day. On exposures and summaries, add `known` to select what the service knew before the clock passed that day. A Stage 3 import retains its historical deployment snapshots and starts the late-scan and knowledge windows at its last accepted day. The journal preserves the originally issued plan and retry responses across later corrections and restarts.
