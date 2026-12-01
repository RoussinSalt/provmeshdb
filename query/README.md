# Query execution

Generate and run parameterized Neo4j queries from JSON requests.

## Running a query

Run commands from the repository root with Python 3.10 or later:

```bash
python -m pip install -r query/requirements.txt
```

Save this example as `request.json`. Replace the seed ID and time window with values from your database:

```json
{
  "query": "Q1",
  "seed_ids": ["123"],
  "window": {
    "start": "2026-01-01T00:00:00Z",
    "end": "2026-01-01T01:00:00Z"
  },
  "max_hops": 4
}
```

Generate a script and inspect its parameters and Cypher. Generation and inspection do not connect to the database. Both output directories below must be new:

```bash
python -m query generate request.json --out generated-query
python generated-query/run_query.py --inspect
```

Set the URI and database name to match your running instance, then execute:

```bash
export NEO4J_URI=bolt://127.0.0.1:7687
export NEO4J_DATABASE=your_database
python generated-query/run_query.py --out query-result
```

If authentication is enabled, also set `NEO4J_USER` and `NEO4J_PASSWORD`. Results are written to `result.json`, with execution status and timing in `summary.json`; `resolved.json` and `executed_queries.jsonl` record the effective parameters and submitted queries.

The generated `run_query.py` can be copied and executed independently. Regenerate it after changing the request.

## Templates

To start from a complete template instead of the minimal example:

```bash
python -m query example Q3 > request.json
```

Replace all placeholder IDs and example times. Omitted optional fields use template defaults.

| Template | Purpose | Main parameters |
| --- | --- | --- |
| [Q1](templates/Q1.json) | Backward trace | `direction` and `max_hops` control traversal. Optional `target` matches IDs or property conditions; `stop.mode` controls whether to continue, stop at the first match, or finish the matching layer (`none`, `first_hit`, `after_hit_layer`). |
| [Q2](templates/Q2.json) | Forward trace | Same parameters as Q1, with `direction` defaulting to `forward`. |
| [Q3](templates/Q3.json) | Connection search | `stages` defines each stage's `direction`, `max_hops`, and required `target`. Use one seed; later stages continue from the previous stage's first match. |
| [Q4](templates/Q4.json) | Ranked nodes | `top_k` limits returned nodes; `candidate_filter.min_score` filters candidates by anomaly score; `scoring` defines score calculation; `ranking` defines the final sort order. |
| [Q5](templates/Q5.json) | Budgeted subgraph | `selection.strategy` chooses the selection method. Within `selection`, `path_budget`, `node_budget`, and `edge_budget` limit selected paths, nodes, and edges. `output.path_limit` only limits path summaries. |

## Common parameters

| Parameter | Meaning |
| --- | --- |
| `query` | Template name: `Q1` through `Q5`. |
| `seed_ids` | Starting entity IDs, supplied as strings. |
| `window.start`, `window.end` | Inclusive time bounds in ISO 8601 format with an explicit timezone. |
| `direction`, `max_hops` | Traversal direction (`forward`, `backward`, `both`) and maximum depth; configure these inside each stage for Q3. |
| `edge_types` | Allowed logical operations, such as `READ` and `WRITE`; `null` allows all supported operations. |
| `graph.node_label`, `graph.id_property` | Entity label and ID property; defaults are `TraceNode` and `index_id`. |
| `limits.row_limit` | Maximum rows returned by each ordinary expansion query. |
| `limits.batch_size`, `limits.timeout_seconds` | States per database request and timeout per query in seconds. |
