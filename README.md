### Asynchronous Log Parser & SIEM Ingestion Pipeline

#### Objective:

Build a high-throughput pipeline that ingests, normalizes, and enriches raw security logs in real time.

#### Technical Tools:

- asyncio, 
- Loguru, 
- pydantic, 
- Elasticsearch / OpenSearch, 
- Docker.

#### Requirements

- Design an async consumer that monitors active system/application log files (e.g., Nginx, Windows Event Logs via Sysmon json exports).
- Use Pydantic to enforce a strict unified schema (like the Elastic Common Schema) on incoming data, discarding or isolating malformed logs to a dead-letter queue.
- Use Python's geoip2 and threat intel feeds (e.g., AbuseIPDB API) to dynamically enrich logs containing IP addresses with location and reputation scores.
- Batch-upload the normalized data into an OpenSearch cluster using asynchronous bulk API endpoints.