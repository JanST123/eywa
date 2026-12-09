# Eywa (`eywa.chat`) — Multi-Tenant Child Safety Matrix Platform (GEMINI.md)

## 1. Vision & Product Concept

**Eywa** (`eywa.chat` — inspired by the youth slang word *"Eywa"* / *"Jawohl"* and *"Ey WhatsApp!"*) is a free, open-source, privacy-first child safety messenger platform built on **Matrix (`Synapse`)**, **`mautrix-whatsapp`**, and **`eywa-guardian`** (Google Gemini AI).

### Core Value Proposition for Parents & Kids
- **Kids use Element X instead of WhatsApp:** All existing WhatsApp contacts and school groups remain reachable through the bridge, while **WhatsApp Channels**, **unwanted WhatsApp voice/video calls**, and **status spam** are naturally eliminated.
- **One-Time Web QR-Code Setup:** Parents register on `eywa.chat` (initially via invite code), receive credentials for both Parent and Child Element X apps, and link the child's WhatsApp once via a **live QR code directly on `eywa.chat`** (powered by `mautrix-whatsapp`'s Provisioning API — no bot-chatting required).
- **Privacy-First Safety (Zero Full Surveillance):** Parents never read complete chat logs. `eywa-guardian` alerts parents on new contacts/groups, runs ephemeral in-memory Gemini safety scans (`store=False`, local pseudonymization) for grooming/cyberbullying/explicit content, and offers on-demand anonymized group summaries (`!summary`).
- **Open-Source Self-Hosting:** Technically savvy parents can self-host the entire stack using the `selfhost/` Docker Compose bundle or `k8s/` manifests.

---

## 2. Architecture in Kubernetes (Namespace `eywa`)

- **Cluster:** 3-node K3s HA cluster (`longhorn` / `longhorn-mariadb` storage, `traefik` ingress, `cloudflared` tunnel).
- **Isolation & Security:**
  - Dedicated PostgreSQL 16 StatefulSet in namespace `eywa` (3 databases: `synapse`, `mautrix_whatsapp`, `eywa_portal`).
  - **Matrix Federation DISABLED** (`federation_domain_whitelist: []`) — external Matrix users cannot contact children.
  - **User Directory DISABLED** (`user_directory.enabled: false`) — Family A cannot search or discover Family B.
  - **Open Registration DISABLED** (`enable_registration: false`) — accounts are provisioned exclusively by `eywa-portal` via Synapse Admin API.
  - **End-to-Bridge Encryption (`encryption.default: true` + `delete_keys`):** All messages in Synapse PostgreSQL are Megolm-encrypted and all media attachments in Synapse `media_store` are AES-256-CTR-encrypted. The bridge discards session keys after delivery (`delete_outbound_on_ack`, `ratchet_on_decrypt`, `delete_fully_used_on_decrypt`), while `verification_levels` are set to `unverified` so Element X and `eywa-guardian` receive keys smoothly without friction. Media retention additionally purges encrypted media blobs after 7 days.

---

## 3. Repository Structure

```text
eywa/
├── README.md                 # Public documentation & Self-Hosting Guide
├── GEMINI.md                 # Architecture & development guidelines
├── LICENSE                   # MIT License
├── .github/workflows/        # GitHub Actions -> ghcr.io/janst123/eywa-{guardian,portal}
├── k8s/                      # Production Kubernetes manifests for namespace `eywa`
├── guardian/                 # Multi-Tenant Python Guardian service (Gemini API >= 2.3.0)
├── portal/                   # eywa.chat Web-UI + FastAPI Onboarding & Live QR-Code API
└── selfhost/                 # Docker Compose bundle for self-hosting parents
```

---

## 4. Implementation Phases

1. **Phase 1 (Core K8s Stack):** Namespace `eywa`, PostgreSQL 16, `matrix-synapse` (v1.164+ with Simplified Sliding Sync), `mautrix-whatsapp` (v0.2610+ with Provisioning API + Double Puppeting), Traefik Ingress (`eywa.chat`, `matrix.eywa.chat`).
2. **Phase 2 (Multi-Tenant Guardian):** Upgrade `guardian/` to load/manage families dynamically from PostgreSQL without restarts, with per-family rate limits.
3. **Phase 3 (`eywa.chat` Web Portal):** Landing page, privacy policy, self-hosting guide, invite-code registration, automated Matrix user provisioning, live WhatsApp QR-code linking via Provisioning API, and 1-click account deletion.
4. **Phase 4 (Cloudflare Tunnel & Beta Launch):** Route `eywa.chat` and `matrix.eywa.chat` via Cloudflare Tunnel and verify full Element X onboarding end-to-end.
