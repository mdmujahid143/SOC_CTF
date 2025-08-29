
Deployment Strategy – Project Guardian 2.0

Candidate: Md Mujahid
Challenge: Real-time PII Defense

⸻

1. Objective

Our redacted dataset demonstrates recurring sensitive attributes that must be protected in real time:
	•	Standalone PII: phone, aadhar, passport, upi_id
	•	Combinatorial PII (PII only when combined): name + email, name + address, email + ip_address
	•	Non-PII examples (should not be marked): product, transaction_id, order_value, single first_name or single email when alone

Goal: Prevent leakage across application, network, and log layers while keeping added latency minimal (target < 5ms per record at the edge).

⸻

2. High-level Architecture (Hybrid, layered)

Protect data in three complementary places to achieve defense-in-depth:
	1.	Sidecar PII Detector (per-pod): scrubs outgoing/incoming payloads & stdout logs at the app boundary.
	2.	API Gateway Plugin (ingress/egress): centralized interception for external traffic (Kong/Envoy plugin).
	3.	Log Pipeline Filter (Fluentd/Logstash): sanitizes logs before storage/indexing (ELK/Splunk/Kafka).

This covers app-level sources (in-memory, stdout), network boundary (external partners/APIs), and observability stack (logs/metrics).

⸻

3. Data Flow (simplified)

Client → App Container → PII Sidecar → (Sanitized outbound traffic) → API Gateway → External Partner
App logs → Sidecar/Log forwarder → Log Filter → ELK/Kibana (sanitized)

⸻

4. Why this hybrid approach?
	•	Sidecar: closest to data source, low-latency, scales with service replicas, easiest to integrate per-team.
	•	Gateway plugin: single control plane for organizational policy and partner protection.
	•	Log filter: prevents PII leakage into long-term indices or external dashboards (audit & compliance).

Tradeoffs:
	•	Gateway provides centralized policy but can be a traffic choke point — scale with replicas and autoscaling.
	•	Sidecar increases per-pod resource usage (small CPU/memory cost), but minimizes latency and false positives by using context from the app.

⸻

5. Implementation Notes (tie to current script/output)

Your redactor produces:
	•	Masked phone patterns: 98XXXXXX10 (keeps first 2 and last 2 digits)
	•	Aadhar masked: XXXX XXXX 9012 (keeps last 4)
	•	Passport masked: PXXXXXXX (keeps prefix)
	•	UPI mask: usXXXXX@paytm (keeps username start & domain)
	•	Names masked to initials replaced with X groups
	•	Addresses/IPs replaced with [REDACTED_PII] when needed

Sidecar behavior
	•	Use the same regex + JSON-safe sanitizer as your script.
	•	Add an is_pii boolean audit field when PII is detected to enable downstream metrics/alerts.
	•	Keep allowlist of keys that are never PII (transaction_id, order_id, product_id, etc.) to avoid false positives.

Gateway plugin
	•	Apply lightweight JSON parsing + same regex rules.
	•	Rate-limit plugin to avoid gateway CPU spikes for extremely large JSON blobs.
	•	Log redaction decisions (no raw PII retention).

Log pipeline
	•	Configure Fluentd/Logstash filter using the same redaction logic.
	•	Keep separate pipeline for high-sensitivity logs (admin/system) where stricter rules apply.

⸻

6. Operational & Security Considerations
	•	Canary rollout: start on non-critical services, evaluate false positives/negatives, then expand.
	•	Observability: track PII detection rate, false-positive rate, latency added per request, errors.
	•	Audit logs: redact raw PII before storage — but retain a hashed token (HMAC) to support lookup for authorized investigations.
	•	Secrets & keys: run redactor with minimized privileges; store configs in sealed k8s secrets.
	•	Performance: implement CPU/Profile tests; keep regular expressions compiled and use streaming JSON parsing for large payloads.
	•	SLOs: impose strict latency targets (<5ms per record at sidecar; gateway budgeted appropriately).
	•	Fail-open vs fail-closed: prefer fail-open for availability, but log incidents where sanitizer fails — for certain endpoints (payments), consider fail-closed and alert.

⸻

7. Deployment Recipe (Kubernetes sidecar example)

# example: add pii-sidecar (pii-detector) next to each app container
apiVersion: apps/v1
kind: Deployment
metadata:
  name: flixkart-api
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: app
          image: flixkart/api:latest
          ports: [{ containerPort: 8080 }]
        - name: pii-sidecar
          image: registry/guardian2/pii-detector:latest
          resources:
            limits: { cpu: "100m", memory: "128Mi" }
            requests: { cpu: "50m", memory: "64Mi" }
          env:
            - name: REDACTION_RULES
              valueFrom:
                configMapKeyRef:
                  name: pii-config
                  key: rules.json

Also deploy:
	•	Gateway plugin manifest (Kong/Envoy config) referencing same rule set.
	•	Fluentd pipeline filter config using the same rules.json.

⸻

8. Testing & Validation
	•	Unit-test sanitizer functions against your supplied dataset and hidden testcases (phones, aadhar, upi, emails, names, address combos).
	•	Integration test with mock external partner to ensure gateway redaction.
	•	Load test to ensure latency SLOs (simulate production qps).

⸻

9. Rollout Plan
	1.	Local dev + unit tests: confirm the script reproduces your redacted CSV.
	2.	Canary Sidecar: deploy to non-critical services, collect metrics & false-positive reports.
	3.	Gateway plugin: enable in staging, then production with autoscaling.
	4.	Full rollout: sidecars for all services + log pipeline filters.
	5.	Hardening: enable fail-closed only on extremely sensitive flows (payment KYC endpoints).

⸻

10. Summary / TL;DR
	•	Use sidecar + gateway + log filter layered deployment.
	•	Maintain consistent rule set (single source of truth rules.json) to avoid drift.
	•	Monitor detection rates and latency; iterate rules to reduce false positives.
	•	Hash & retain identifiers only when strictly required and under audit controls.

⸻
