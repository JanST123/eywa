# Operations & Maintenance Guide (`OPERATION.md`)

This document describes how to update, back up, and restore the `eywa.chat` Kubernetes stack running in the `eywa` namespace.

---

## 1. Component Overview & Expected Downtime

| Component | Manifest | Replicas | Persistent Storage | Expected Update Downtime | Impact During Update |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **`eywa-portal`** | `k8s/50-portal.yaml` | 2 | None (stateless) | **0 s (Zero-Downtime)** | Rolling update; website & parent dashboard stay available continuously. |
| **`element-web`** | `k8s/55-element-web.yaml` | 1 *(2 for zero-downtime)* | None (stateless) | **~5 s** *(0 s with 2 replicas)* | Static web client only; active sessions reconnect automatically. |
| **`eywa-guardian`** | `k8s/40-guardian.yaml` | 1 | `guardian-data` PVC (Olm/Megolm crypto store + sync state) | **~5–10 s** | No missed alerts. Resumes from its persisted Matrix `next_batch` sync token after restart. |
| **`mautrix-whatsapp`** | `k8s/30-mautrix-whatsapp.yaml` | 1 | PostgreSQL (`mautrix_whatsapp`) | **~10–20 s** | WhatsApp allows only one active bridge session per account. WhatsApp buffers messages server-side and delivers them upon reconnect — **no message loss**. |
| **`matrix-synapse`** | `k8s/20-synapse.yaml` | 1 | `synapse-data` PVC + PostgreSQL (`synapse`) | **~20–60 s** *(longer if major DB schema migrations run)* | Element X / Element Web briefly show "Connecting…" and sync automatically once Synapse is back. |
| **`postgres`** | `k8s/10-postgres.yaml` | 1 | `pgdata-postgres-0` PVC (Longhorn) | **~15–30 s** (minor) / **5–15 min** (major) | All dependent services briefly lose DB access and reconnect automatically after restart. Major upgrades (e.g., PG 16 → 17) require a planned maintenance window. |

> **Tip:** Schedule updates to `matrix-synapse`, `mautrix-whatsapp`, or `postgres` during low-traffic hours (e.g., 03:00 local time) so brief reconnects go unnoticed.

---

## 2. Pre-Update Checklist (Stateful Services)

Before updating **`matrix-synapse`**, **`mautrix-whatsapp`**, or **`postgres`**:

1. **Check upstream release notes** for breaking config changes or required database migrations.
2. **Create a logical PostgreSQL dump** (recommended in addition to Longhorn PVC snapshots — see Section 4):
   ```bash
   kubectl -n eywa exec statefulset/postgres -- \
     pg_dumpall -U postgres | gzip > eywa-pg-backup-$(date +%Y%m%d-%H%M).sql.gz
   ```
3. **Trigger a Longhorn snapshot/backup** for the PVCs in namespace `eywa`:
   - `pgdata-postgres-0` (PostgreSQL data)
   - `synapse-data` (Synapse signing key & 7-day encrypted media cache)
   - `guardian-data` (Guardian Olm/Megolm E2EE crypto store & room state)

---

## 3. Component Update Procedures

All commands assume `kubectl` is pointed at the cluster (e.g., via `KUBECONFIG`).

### 3.1 `eywa-portal` (Zero-Downtime)

New images (`ghcr.io/janst123/eywa-portal:latest`) are built automatically by GitHub Actions on push to `main`.

```bash
kubectl -n eywa rollout restart deployment/eywa-portal
kubectl -n eywa rollout status deployment/eywa-portal --timeout=90s
```

### 3.2 `eywa-guardian` (~5–10 s)

New images (`ghcr.io/janst123/eywa-guardian:latest`) are built automatically by GitHub Actions on push to `main`.

```bash
kubectl -n eywa rollout restart deployment/eywa-guardian
kubectl -n eywa rollout status deployment/eywa-guardian --timeout=90s
kubectl -n eywa logs deployment/eywa-guardian --tail=30
```

### 3.3 `element-web` (~5 s, or Zero-Downtime with 2 Replicas)

```bash
kubectl -n eywa rollout restart deployment/element-web
kubectl -n eywa rollout status deployment/element-web --timeout=90s
```

### 3.4 `mautrix-whatsapp` (~10–20 s)

1. Update the pinned image tag in `k8s/30-mautrix-whatsapp.yaml` (e.g., `dock.mau.dev/mautrix/whatsapp:v0.2610.0`).
2. Apply and verify:
   ```bash
   kubectl apply -f k8s/30-mautrix-whatsapp.yaml
   kubectl -n eywa rollout status deployment/mautrix-whatsapp --timeout=120s
   kubectl -n eywa logs deployment/mautrix-whatsapp --tail=30
   ```
   Look for `Bridge started` and `Successfully authenticated` in the logs.

### 3.5 `matrix-synapse` (~20–60 s)

1. Update **both** image references (initContainer + main container) in `k8s/20-synapse.yaml` (e.g., `ghcr.io/element-hq/synapse:v1.164.2`).
2. Apply and monitor startup & DB migrations:
   ```bash
   kubectl apply -f k8s/20-synapse.yaml
   kubectl -n eywa rollout status deployment/matrix-synapse --timeout=180s
   kubectl -n eywa logs deployment/matrix-synapse --tail=40
   ```
3. Verify health:
   ```bash
   curl -fsS https://matrix.eywa.chat/_matrix/client/versions
   ```

### 3.6 `postgres` (Minor vs. Major Upgrades)

- **Minor version update** (within `postgres:16-alpine`, e.g., `16.4` → `16.6`):
  ```bash
  kubectl -n eywa rollout restart statefulset/postgres
  kubectl -n eywa rollout status statefulset/postgres --timeout=120s
  ```
- **Major version upgrade** (e.g., `postgres:16-alpine` → `postgres:17-alpine`, **5–15 min planned maintenance**):
  1. Scale down writers to freeze database state:
     ```bash
     kubectl -n eywa scale deployment/matrix-synapse deployment/mautrix-whatsapp deployment/eywa-guardian deployment/eywa-portal --replicas=0
     ```
  2. Export a full logical dump:
     ```bash
     kubectl -n eywa exec statefulset/postgres -- \
       pg_dumpall -U postgres > eywa-pg16-migration.sql
     ```
  3. Provision a fresh PVC for the new PostgreSQL major version, update the image tag in `k8s/10-postgres.yaml`, apply, and restore:
     ```bash
     kubectl -n eywa exec -i statefulset/postgres -- \
       psql -U postgres < eywa-pg16-migration.sql
     ```
  4. Scale deployments back up:
     ```bash
     kubectl -n eywa scale deployment/matrix-synapse deployment/mautrix-whatsapp deployment/eywa-guardian --replicas=1
     kubectl -n eywa scale deployment/eywa-portal --replicas=2
     ```

---

## 4. Backup & Restore Strategy

### Longhorn PVC Backups vs. Logical `pg_dump`

| Aspect | Longhorn PVC Snapshot / Backup | Logical `pg_dump` / `pg_dumpall` |
| :--- | :--- | :--- |
| **Consistency** | *Crash-consistent* (like a sudden power loss; PostgreSQL replays its WAL on startup and recovers cleanly in almost all cases, though not 100% immune to rare torn-write edge cases under heavy write load). | **100% transactionally consistent** point-in-time SQL snapshot. |
| **Granularity** | Entire volume only (`synapse` + `mautrix_whatsapp` + `eywa_portal` together). | Can restore a single database independently. |
| **PostgreSQL Major Upgrades** | Tied to exact PostgreSQL major version (`16.x`). | Portable across PostgreSQL versions (`16` → `17`). |
| **Restore Speed** | Very fast (volume restore in Longhorn UI). | Fast for small/medium DBs; slower for very large DBs. |

**Setup in this repo:** In addition to Longhorn recurring PVC backups, `k8s/15-postgres-backup.yaml` deploys a nightly `CronJob` (`postgres-backup`, 02:30 UTC) that dumps `globals.sql.gz` plus per-database compressed dumps (`synapse.dump`, `mautrix_whatsapp.dump`, `eywa_portal.dump`) onto the dedicated `postgres-backups` Longhorn PVC with **14-day retention**.

**Trigger an immediate backup manually:**
```bash
kubectl -n eywa create job --from=cronjob/postgres-backup postgres-backup-manual-$(date +%H%M)
```

### Manual Per-Database Backup & Restore

The PostgreSQL instance hosts three databases: `synapse`, `mautrix_whatsapp`, and `eywa_portal`.

**Backup a single database:**
```bash
kubectl -n eywa exec statefulset/postgres -- \
  pg_dump -U postgres -Fc eywa_portal > eywa_portal-$(date +%Y%m%d).dump
```

**Restore a single database** (stop the corresponding deployment first):
```bash
kubectl -n eywa scale deployment/eywa-portal --replicas=0
kubectl -n eywa exec -i statefulset/postgres -- \
  pg_restore -U postgres -d eywa_portal --clean --if-exists < eywa_portal-YYYYMMDD.dump
kubectl -n eywa scale deployment/eywa-portal --replicas=2
```

### Critical Non-Database Secrets & PVCs

- **`k8s/01-secrets.yaml`** (gitignored): Contains the Synapse registration secret, WhatsApp bridge tokens, `WHATSAPP_DIRECT_MEDIA_KEY`, Gemini API key, and SMTP credentials. Keep an encrypted off-cluster copy (e.g., password manager).
- **`synapse-data` PVC**: Contains the homeserver signing key (`eywa.chat.signing.key`). Backing this up via Longhorn is essential — losing the signing key invalidates homeserver identity.
- **`guardian-data` PVC**: Contains the Guardian's Olm/Megolm E2EE keys and known-room state. If lost, the Guardian can still run, but existing rooms would need to be re-synced.

---

## 5. Rollback & Quick Health Checks

```bash
# Check pod status across the namespace
kubectl -n eywa get pods -o wide

# Roll back a Deployment to its previous ReplicaSet
kubectl -n eywa rollout undo deployment/<name>

# Tail recent logs
kubectl -n eywa logs deployment/eywa-portal --tail=50
kubectl -n eywa logs deployment/eywa-guardian --tail=50
kubectl -n eywa logs deployment/mautrix-whatsapp --tail=50
kubectl -n eywa logs deployment/matrix-synapse --tail=50
```
