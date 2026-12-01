# HOLMES

Starting from a point-of-interest (POI) event, HOLMES expands a local causal neighborhood, matches attack behavior rules, builds a high-level scenario graph, and produces threat scores and alerts.

## Running the pipeline

Run commands from this directory with Python 3.10 or later:

```bash
python -m pip install -r requirements.txt
python -B -m holmes run-poi --help
```

Edit `config/example.yaml` to match your database connection, node label, and identifier type. Use `relationship_mode: event` for raw events or `typed_cpr` for typed compressed relationships. Uncomment the PostgreSQL section to use PostgreSQL instead of Neo4j.

Set `POI_EVENT_ID`, `WINDOW_START_NS`, and `WINDOW_END_NS` for your investigation. Window timestamps are integer nanoseconds:

```bash
python -B -m holmes run-poi \
  --config config/example.yaml \
  --poi-event-id "$POI_EVENT_ID" \
  --window-start-ns "$WINDOW_START_NS" \
  --window-end-ns "$WINDOW_END_NS" \
  --output outputs/poi
```

The output directory contains the POI event, expansion summary, scenario graph, alerts, and run summary as JSON files.

Window replay and automatic candidate detection are also available:

```bash
python -B -m holmes run-window --help
python -B -m holmes run-candidates --help
```
