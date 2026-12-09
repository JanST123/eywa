# 🛡️ Eywa (`eywa.chat`) — Privacy-First Child Safety for WhatsApp via Matrix

**Eywa** lets children stay in touch with their school groups and friends on WhatsApp **without giving them the full WhatsApp app**. Kids use **Element X** (iOS/Android), while parents receive instant alerts for new contacts, AI-powered warnings for serious risks (cyberbullying, grooming, explicit content), and anonymized group summaries—**without ever reading full private chat logs**.

---

## ✨ Why Eywa?

- **No WhatsApp Channels & No Unknown Calls:** Because kids communicate exclusively through Element X + the Matrix WhatsApp Bridge, WhatsApp Channels and spam calls are naturally blocked.
- **Privacy-First Safety:** Messages are scanned ephemerally in RAM via Google Gemini (`store=False`, local pseudonymization). Parents only receive alerts when genuine risks are detected.
- **Simple Web Onboarding:** Register with an invite code on `eywa.chat` and scan the WhatsApp QR code directly on the website.
- **100% Open Source & Self-Hostable:** Run it on our hosted beta (`eywa.chat`) or self-host the entire stack on your own server.

---

## 🏠 Self-Hosting (Minimum Requirements)

For privacy-conscious and technically experienced parents who want full control on their own server:
- **Server:** Any Linux VPS with **2 vCPUs, 4 GB RAM, 20 GB SSD** (Ubuntu/Debian)
- **Domain:** One domain (e.g. `family-chat.example.com`) with HTTPS
- **API Key:** A Google Gemini API key (`gemini-3.5-flash-lite` costs only a few cents per child/month)
- **Deployment:** See [`k8s/`](k8s/) for Kubernetes or [`guardian/`](guardian/) + [`selfhost/`](selfhost/) for Docker Compose.

---

## 📦 Monorepo Structure

- [`k8s/`](k8s/) — Production Kubernetes manifests for the `eywa` namespace (PostgreSQL, Synapse, `mautrix-whatsapp`, `eywa-guardian`, `eywa-portal`, Traefik Ingress)
- [`guardian/`](guardian/) — Multi-Tenant Matrix Child Guardian service (`matrix-nio`, `google-genai`)
- [`portal/`](portal/) — `eywa.chat` onboarding website, Element X guides & live WhatsApp QR-code API
- [`selfhost/`](selfhost/) — Single-server Docker Compose setup for self-hosters

---

## 📄 License

Licensed under the **MIT License** — see [LICENSE](LICENSE).
