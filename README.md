# FDE Enterprise Agents Suite

A five-service Forward Deployed Engineering (FDE) reference suite built with **FastAPI**, **SQLite (WAL mode)**, and **Pytest**, designed for enterprise integration, security governance, resilient ingestion, retrieval access control, release gating, and financial reconciliation.

## Architecture & Modules

| Module | Port | Focus Area | Key Capabilities |
| :--- | :---: | :--- | :--- |
| **`01-safegate-mcp`** | `8001` | Zero-Trust AI Tool Governance | Tool policy enforcement, human-in-the-loop approval pause, SHA-256 tamper-evident audit ledger |
| **`02-chaosingest`** | `8002` | Resilient Data Ingestion | Self-healing schema drift handling, dead-letter queue (DLQ) replay, HMAC request authentication |
| **`03-vaultrag`** | `8003` | Secure Retrieval (RAG) | Retrieval-time RBAC/ACL filtering so users only access authorized document chunks |
| **`04-eval-cicd`** | `8004` | Agent & LLM Release Gate | Deterministic evaluation checks and CI/CD release gating before promotion |
| **`05-multibank-recs`** | `8005` | Financial & ERP Reconciliation | Multi-bank statement and ERP ledger matching and discrepancy tracking |

## Quick Start (Local / PowerShell)

```powershell
# Run tests across the suite
pytest
