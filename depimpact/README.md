# DEPIMPACT

Starting from a point-of-interest (POI) event, the pipeline performs backward causal expansion, parallel-edge merging, feature weighting, impact propagation, and entry-point ranking. It then expands forward from candidate entry points to produce a critical subgraph.

## Running the pipeline

Run commands from this directory. Dependencies are declared in `pyproject.toml`:

```bash
python -B -m depimpact run --help
```

`configs/connection.env.example` provides a generic Neo4j connection example. Edit it to match your database, then export its settings into the current shell. The CLI does not load the file automatically:

```bash
set -a
source configs/connection.env.example
set +a
```

Connection settings can also be supplied through command-line arguments. Set `POI_EVENT_ID`, `WINDOW_START_NS`, and `WINDOW_END_NS` for your investigation, using integer nanosecond timestamps for the time window, then specify an output directory:

```bash
python -B -m depimpact run \
  --database "$NEO4J_DATABASE" \
  --node-label "$DEPIMPACT_NODE_LABEL" \
  --poi-event-id "$POI_EVENT_ID" \
  --window-start-ns "$WINDOW_START_NS" \
  --window-end-ns "$WINDOW_END_NS" \
  --output outputs/poi
```

Use `--graph-mode event` for raw Neo4j events and `--graph-mode cpr` for ProvMeshDB. For PostgreSQL, use `--backend postgres --graph-mode event` and specify connection settings with `--pg-host`, `--pg-port`, `--user`, `--password`, and `--database` as needed.

## Pipeline code

- `depimpact/cli.py`: command-line entry point and backend selection.
- `pipeline.py`, `expansion.py`: backward and forward causal expansion and pipeline orchestration.
- `merge.py`, `features.py`, `clustering.py`: parallel-edge merging and dependency weighting.
- `impact.py`: impact propagation and entry-point ranking.
- `neo4j_adapter.py`, `postgres_adapter.py`: database retrieval.
- `output.py`: critical-subgraph and analysis-result output.

The database and raw events must be provided by an external instance. This directory retains the historical algorithms used in the paper experiments; the connection configuration is a generic example.
