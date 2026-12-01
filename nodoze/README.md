# NoDoze

Build a local dependency graph from an alert event, score dependency paths, and export an explanation subgraph.

## Setup

Run commands from this directory with Python 3.10 or later:

```bash
python -m pip install -r requirements.txt
```

Provide an existing database containing events, entity types, and node anomaly scores. Edit `configs/example.yaml` to match its connection settings, node label, and score scale.

Set `expansion.backend` to `event` for Neo4j EVENT relationships, `cpr_split` for Neo4j CPR relationships, or `postgres` for PostgreSQL. Configure the corresponding `neo4j` or `postgres` section.

## Run

For a single alert:

```bash
python -B scripts/03_run_nodoze.py \
  --config configs/example.yaml \
  --event-id 1 --out-dir outputs/single
```

For a batch, edit `data/example.json` and run:

```bash
python -B scripts/04_run_alert_batch.py \
  --config configs/example.yaml \
  --alerts data/example.json \
  --out-dir outputs/batch
```

The event ID `1` is a placeholder; replace it with an event ID from your database.

Each alert produces a `result.json` containing scores, selected paths, an explanation subgraph, and timing information. Batch runs also produce `summary.json` and `summary_zh.md`.

Use `--help` on any script for its command-line options. Preparation scripts write generated files to `outputs/`.
