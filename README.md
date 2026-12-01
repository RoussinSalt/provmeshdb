# ProvMeshDB

## 1. Requirements

Use the following environment for preprocessing and database import:

| Component | Version |
| --- | --- |
| Operating system | Ubuntu 22.04 LTS, 64-bit Linux |
| Python | 3.10 |
| GCC (`g++`) | 10.5.0, with C++17 and OpenMP support |
| NumPy | 1.24.3 |
| NetworkX | 2.8.7 |
| Java | OpenJDK 17 |
| Neo4j | 5.4 |

The import script uses an initial JVM heap of 8 GB, a maximum heap of 16 GB, and a page cache of 16 GB. These settings can be changed through `HEAP_INITIAL`, `HEAP_MAX`, and `PAGECACHE`.

## 2. Data Format

Provide normalized provenance records and entity suspiciousness scores as UTF-8, comma-separated CSV files with a header row.

| Records | Required information |
| --- | --- |
| Entities | A unique entity identifier, entity type, and associated attributes, such as file paths or network addresses |
| Audit events | An event identifier, source and destination entity identifiers, event type, and timestamp |
| Suspiciousness scores | An entity identifier and its suspiciousness score |

Use consistent entity identifiers across all records. Represent timestamps as integer nanoseconds and suspiciousness scores as finite floating-point values. Scores can come from upstream detectors, alerting rules, or threat-intelligence feeds.

RHG construction uses a time window over the event timestamps, an anchor threshold, backward and forward hop bounds, and a per-hop neighbor budget.

## 3. Ingestion Guide

Run the commands below from the repository root. Replace `/path/to/...` with your input, output, Java, and Neo4j installation paths. Choose a new preprocessing output directory and a new database output directory.

### 3.1. Prepare the loader inputs

Place the following files in one input directory:

| File | Contents |
| --- | --- |
| `file_nodes.csv` | File entities |
| `netflow_nodes.csv` | Network-flow entities |
| `subject_nodes.csv` | Process entities |
| `events.csv` | Audit events |
| `node_scores.csv` | Entity suspiciousness scores |

The entity CSVs require `neo4j_id:ID(TraceNode)`, `index_id`, and `:LABEL`. Use consistent node identifiers and semicolons to separate Neo4j labels, including `TraceNode` and the entity type. Additional entity attributes can be retained as columns.

The event CSV uses this header and column order, with one event per line and unquoted fields:

```csv
:START_ID(TraceNode),:END_ID(TraceNode),:TYPE,src_node,src_index_id,operation,dst_node,dst_index_id,event_uuid,timestamp_rec:long,_id:long
```

Use nonnegative 32-bit integer endpoint IDs and event IDs (`_id:long`), written without leading zeros, and integer nanosecond timestamps in `timestamp_rec:long`. Event UUIDs contain at most 36 bytes.

The score CSV requires two columns:

```csv
node_id,anomaly_score
```

RHG windows are generated internally from event timestamps, with a default duration of 15 minutes. The program selects candidate seeds from entity types and final scores: process nodes with scores above `4.006029987335205`, file nodes with scores of at least `7.0`, and network-flow nodes with scores of at least `6.0`.

The generated node IDs are saved to `/path/to/preprocessed/rhg/seed_ids.txt`. RHG anchors must belong to this list and satisfy `anomaly_score > 4.006029987335205`. Risk buckets guide neighbor selection during expansion. These are the default score settings; use `--threshold`, `--file-seed-min-score`, `--netflow-seed-min-score`, and `--risk-bounds` for a different upstream scoring configuration.

### 3.2. Set up the environment and compile

```bash
python3.10 -m venv .venv
source .venv/bin/activate
python -m pip install numpy==1.24.3 networkx==2.8.7

export JAVA_HOME=/path/to/jdk-17
export NEO4J_HOME=/path/to/neo4j-5.4

python provmeshdb/preprocess/build.py
```

### 3.3. Preprocess the data

```bash
python provmeshdb/preprocess/run_pipeline.py \
  --raw-dir /path/to/input_csv \
  --output-dir /path/to/preprocessed \
  --rhg-python "$(command -v python)" \
  --cache-mode disk \
  --event-cache-mode off \
  --output-mode buffered
```

### 3.4. Import into Neo4j

```bash
bash provmeshdb/import/import_module3_to_neo4j.sh \
  --csv-dir /path/to/preprocessed/prepared \
  --result-dir /path/to/database \
  --db-name provmeshdb \
  --base-node-label TraceNode \
  --neo4j-home "$NEO4J_HOME"
```


## 4. Query Guide

The [query module](query/README.md) converts JSON requests into standalone Python execution scripts and parameterized Cypher. Choose Q1 (backward trace), Q2 (forward trace), Q3 (connection search), Q4 (risk-ranked expansion), or Q5 (budgeted subgraph). Parameters control targets, traversal, stopping, ranking, and budgets.

Use Python 3.10 or later. Create a request from one of the five templates, then replace its placeholder IDs and example time window:

```bash
python -m pip install -r query/requirements.txt
python -m query example Q1 > /tmp/request.json
```

After editing the request, generate into a new directory and inspect the effective parameters and Cypher:

```bash
python -m query generate /tmp/request.json --out /tmp/generated-query
python /tmp/generated-query/run_query.py --inspect
```

Before executing a query, start Neo4j with the configuration generated by the import in Section 3.4. Skip this step if Neo4j is still running after an import with `--leave-running`:

```bash
NEO4J_CONF=/path/to/database/conf "$NEO4J_HOME/bin/neo4j" start
```

Wait until Neo4j accepts Bolt connections, then execute against the imported database using a new result directory:

```bash
export NEO4J_URI=bolt://127.0.0.1:7687
export NEO4J_DATABASE=provmeshdb
python /tmp/generated-query/run_query.py --out /tmp/query-result
```

Set `NEO4J_USER` and `NEO4J_PASSWORD` if authentication is enabled. Execution uses a read-only session; generation and inspection do not connect to the database. The script embeds the resolved request, query text, and runtime and can run outside this checkout. See the [query guide](query/README.md) for execution steps and main parameters.

## 5. Dataset Downloads

The datasets are available through the official DARPA Transparent Computing releases:

| Datasets | Download | DARPA release page |
| --- | --- | --- |
| CADETS-E3, TRACE-E3 | [Engagement 3](https://drive.google.com/open?id=1QlbUFWAGq3Hpl8wVdzOdIoZLFxkII4EK) | [E3 release](https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md) |
| THEIA-E5 | [Engagement 5](https://drive.google.com/drive/folders/1okt4AYElyBohW4XiOBqmsvjwXsnUjLVf) | [E5 release](https://github.com/darpa-i2o/Transparent-Computing/blob/master/README.md) |
