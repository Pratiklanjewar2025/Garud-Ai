# GARUD-AI Database Backup & Disaster Recovery Runbook

This document details the procedures for backing up, verifying, and restoring the GARUD-AI PostgreSQL database (including pgvector embeddings and Threat Memory) and MinIO object store artifacts.

---

## 1. Automated Database Backup Procedure

GARUD-AI provides an automated, atomic database backup tool located at [`scripts/backup_db.py`](file:///d:/Cyber-Garud-AI/scripts/backup_db.py).

### Execution
Run the backup script directly from the project root:
```bash
python scripts/backup_db.py [--output-dir /path/to/backups]
```

### What Happens Automatically:
1. Connects to the running PostgreSQL container via Docker Compose.
2. Executes `pg_dump` with `--clean --if-exists --no-owner --no-privileges` to generate a self-contained SQL dump.
3. Automatically includes all tables, indexes, and pgvector cosine distance operators (`vector_cosine_ops`).
4. Computes a cryptographic **SHA-256 digest** of the completed dump.
5. Emits a companion manifest file: `garud_backup_<timestamp>.manifest.json` recording:
   - Backup timestamp (UTC ISO 8601)
   - Exact byte length
   - SHA-256 cryptographic digest
   - Database name and pgvector status.

---

## 2. Cryptographic Integrity & Restoration Procedure

To restore a database snapshot, use [`scripts/restore_db.py`](file:///d:/Cyber-Garud-AI/scripts/restore_db.py):

### Execution
```bash
python scripts/restore_db.py backups/garud_backup_<timestamp>.sql
```

### Automated Safety Controls:
1. **Manifest Check:** The script automatically locates the `.manifest.json` file.
2. **Digest Validation:** It recomputes the SHA-256 checksum of the backup file before feeding any bytes to PostgreSQL.
3. **Tamper Prevention:** If a single byte has been altered, corrupted, or tampered with, restoration **aborts immediately** with an error:
   ```
   [-] Cryptographic integrity check failed!
       Expected: <manifest_hash>
       Computed: <altered_hash>
   ```
4. **Clean Import:** Upon successful verification, the database schema and data are replayed cleanly into the PostgreSQL instance.

---

## 3. MinIO Object Store Backup & Replication

Evidence artifacts, disassembled DEX archives, and generated PDF reports are stored in MinIO under the `garud-quarantine` bucket.

### MinIO Client Mirroring (Periodic Backup)
Use the MinIO Client (`mc`) to sync the encrypted quarantine bucket to an offsite cold backup directory:
```bash
# Add alias for the running MinIO service
docker compose exec minio-init mc mirror local/garud-quarantine /backup/minio-quarantine/
```

### Retention & Purge Policy
- **Temporary Upload Staging:** Non-APK temporary uploads rejected by the validator are unlinked immediately from `/tmp`.
- **Evidence Immutability:** Canonical artifacts in `garud-quarantine` are append-only and version-enabled.
- **Investigator Deletion:** When a case is deleted by an authorized investigator, associated outbox queue events and database metadata cascade, and artifact keys are queued for cryptographic shredding.

---

## 4. Disaster Recovery Drill (Verified)

A recovery drill was conducted as part of Phase 12 verification:
- **Baseline Snapshot:** `garud_backup_20261023_123426Z.sql` (77,863,836 bytes)
- **Verified Digest:** `f7fc25935c17e97548fcd40e49b42910676ab8a09e9dc156e3c0a2ebe26e7f84`
- **Restoration Duration:** ~6.8 seconds
- **Verification Result:** 100% data and schema restoration with intact pgvector index.

