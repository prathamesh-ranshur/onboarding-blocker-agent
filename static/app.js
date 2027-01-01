let LAST_RESULT = null;
        const SAMPLES = {
            sso: {
                customer_id: "northstar-sso-01",
                log: "2026-12-26T14:30:00Z ERROR ERR_SAML_ACS_MISMATCH user=admin@northstar.io Okta SAMLResponse Destination https://auth.acmecloud.io/v1/sso/acs/ did not match SP ACS URL."
            },
            webhooks: {
                customer_id: "fintech-wh-02",
                log: "2026-12-26T14:31:00Z ERROR ERR_WEBHOOK_SIG_INVALID user=devops@fintech.io signing_secret=whsec_998877665544332211 Receiver parsed JSON with json.dumps(req.json()) before HMAC-SHA256 verification on X-Acme-Signature."
            },
            api_auth: {
                customer_id: "globex-api-03",
                log: "2026-12-26T14:32:00Z 403 Forbidden ERR_INSUFFICIENT_SCOPE_403 Authorization: Bearer acme_live_778899001122334455 POST /v2/pipelines/sync requires pipelines:write scope."
            },
            cors_networking: {
                customer_id: "initech-web-04",
                log: "2026-12-26T14:33:00Z ERROR ERR_CORS_ORIGIN_BLOCKED Origin https://portal.initech.io blocked because No 'Access-Control-Allow-Origin' header is present on the requested resource with credentials=include."
            },
            rate_limit: {
                customer_id: "acme-sync-04",
                log: '2026-12-26T14:40:11Z HTTP/1.1 429 Too Many Requests\n{"error": "rate_limit_exceeded", "retry_after_seconds": 12}\nX-RateLimit-Remaining: 0\nWorker pool dispatched 40 parallel GET /v1/users requests during initial customer backfill.'
            },
            tls_chain: {
                customer_id: "initech-edge-02",
                log: "2026-12-26T14:42:05Z TLS handshake failed on webhook target https://api.customer.example.com:443\nSSL certificate problem: unable to get local issuer certificate\nUNABLE_TO_VERIFY_LEAF_SIGNATURE (works in Chrome desktop, fails in Python/curl worker)."
            }
        };

        const $ = (id) => document.getElementById(id);

        function escapeHtml(str) {
            return String(str)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;");
        }

        function highlightRedactions(text) {
            return escapeHtml(text).replace(
                /(\[REDACTED_[A-Z_]+\])/g,
                '<span class="redact-token">$1</span>'
            );
        }

        function badge(text, cls = "") {
            return `<span class="pill ${cls}">${escapeHtml(text)}</span>`;
        }

        // --- Sign-in: the server keeps the session in an HttpOnly cookie, never readable here ---
        let SESSION = { role: null, login_required: false, admin_enabled: false };

        function openLogin() {
            $("login-error").style.display = "none";
            $("loginModal").classList.remove("hidden");
            $("login-key").focus();
        }

        function closeLogin() {
            $("loginForm").reset();
            $("loginModal").classList.add("hidden");
        }

        // fetch() that asks the user to sign in when their session is missing or has expired.
        async function apiFetch(url, options) {
            const res = await fetch(url, options);
            if (res.status === 401) {
                await loadSession();
                openLogin();
                throw new Error("Please sign in and try again.");
            }
            return res;
        }

        async function loadSession() {
            try {
                const res = await fetch("/auth/session");
                if (res.ok) SESSION = await res.json();
            } catch (_) { }
            const authBtn = $("btn-auth");
            authBtn.textContent = SESSION.role ? `Sign Out (${SESSION.role})` : "Sign In";
            authBtn.classList.toggle("hidden", !SESSION.login_required && !SESSION.admin_enabled);
            document.querySelectorAll("[data-admin-only]").forEach((el) =>
                el.classList.toggle("hidden", SESSION.role !== "admin")
            );
        }

        $("btn-auth").addEventListener("click", async () => {
            if (!SESSION.role) return openLogin();
            await fetch("/auth/logout", { method: "POST" });
            await loadSession();
        });
        $("closeLoginModal").addEventListener("click", closeLogin);
        $("loginForm").addEventListener("submit", async (e) => {
            e.preventDefault();
            const err = $("login-error");
            err.style.display = "none";
            try {
                const res = await fetch("/auth/login", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ key: $("login-key").value })
                });
                if (res.status === 429) throw new Error("Too many attempts. Please wait a minute.");
                if (!res.ok) throw new Error("That key was not accepted.");
                closeLogin();
                await loadSession();
                await loadStats();
            } catch (ex) {
                err.textContent = ex.message || "Sign-in failed.";
                err.style.display = "block";
            }
        });

        async function loadHealth() {
            try {
                const res = await fetch("/health");
                const h = await res.json();
                $("pill-llm").textContent = `llm: ${h.llm_mode === "gemini_live" ? h.pro_model : "offline"}`;
                $("pill-llm").className = `pill ${h.llm_mode === "gemini_live" ? "ok" : "warn"}`;
                $("pill-rag").textContent = `rag: ${h.rag_backend}`;
                $("pill-rag").className = `pill ${h.redis_connected ? "ok" : "info"}`;
                $("pill-cag").textContent = `cag: ${h.cag_status}`;
                $("pill-cag").className = `pill ${h.cag_status === "active" ? "ok" : ""}`;
                $("pill-chunks").textContent = `chunks: ${h.indexed_chunks}`;
            } catch (e) {
                $("pill-llm").textContent = "llm: offline";
                $("pill-llm").className = "pill danger";
            }
        }

        async function loadStats() {
            try {
                const res = await fetch("/cache/stats");
                if (!res.ok) return;
                const s = await res.json();
                $("st-exact").textContent = s.exact_hits;
                $("st-semantic").textContent = s.semantic_hits;
                $("st-misses").textContent = s.misses;
                $("st-rate").textContent = `${Math.round(s.hit_rate * 100)}%`;
                $("st-entries").textContent = s.cached_entries;
            } catch (_) { }
        }

        const STAGE_ORDER = ["redact", "cache", "triage", "rag", "specialist", "verify"];
        const NODE_TO_STEP = {
            redact: "redact",
            cache_lookup: "cache",
            triage: "triage",
            retrieve: "rag",
            sso_specialist: "specialist",
            webhooks_specialist: "specialist",
            api_auth_specialist: "specialist",
            cors_network_specialist: "specialist",
            general_specialist: "specialist",
            verify_citations: "verify"
        };

        function resetStepper() {
            document.querySelectorAll("#pipeline-stepper .step-node").forEach((el) => {
                el.classList.remove("active", "done", "skipped", "blocked");
                el.title = "";
                el.querySelector(".step-ms")?.remove();
            });
        }

        function setStepState(step, state, ms = null, note = "") {
            const el = document.querySelector(`#pipeline-stepper [data-node="${step}"]`);
            if (!el) return;

            el.classList.remove("active", "done", "skipped", "blocked");
            el.classList.add(state);
            if (note) el.title = note;
            el.querySelector(".step-ms")?.remove();

            const tag = document.createElement("span");
            tag.className = "step-ms";
            if (state === "skipped") {
                tag.textContent = "skip";
                el.appendChild(tag);
            } else if (state === "blocked") {
                tag.textContent = "blocked";
                el.appendChild(tag);
            } else if (ms !== null && ms !== undefined) {
                tag.textContent = ms >= 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
                el.appendChild(tag);
            }
        }

        function finalizeStepperFromResult(result) {
            const timings = result._stage_timings_ms || result.stage_timings_ms || {};
            const isCacheHit = Boolean(result.cache_hit);
            const isBlocked =
                result.model_used === "guardrail-blocked" ||
                result.status === "blocked" ||
                result.blocked === true;

            resetStepper();

            if (isBlocked) {
                setStepState("redact", "done", timings.redact ?? null);
                setStepState("cache", "done", timings.cache ?? null);
                setStepState("triage", "blocked", timings.triage ?? null, "Prompt injection guardrail triggered");
                ["rag", "specialist", "verify"].forEach((s) =>
                    setStepState(s, "skipped", null, "Halted by Triage guardrail")
                );
                return;
            }

            for (const s of STAGE_ORDER) {
                if (isCacheHit && ["triage", "rag", "specialist", "verify"].includes(s)) {
                    setStepState(s, "skipped", null, "Served from cache");
                } else if (s === "verify" && !result.all_citations_verified && !isCacheHit) {
                    setStepState(s, "active", timings[s] ?? null, "Citation verification failed");
                } else {
                    setStepState(s, "done", timings[s] ?? null);
                }
            }
        }

        function renderMetaBadges(data) {
            const category = data.category || data.domain || "unknown";
            const severity = (data.severity || "unknown").toLowerCase();
            const isCacheHit = Boolean(data.cache_hit);
            const citations = Array.isArray(data.citations) ? data.citations : [];
            const verifiedCount = citations.filter((c) => c.verified).length;
            const totalCitations = citations.length;
            const latencyMs = data._latency_ms ?? data.latency_ms ?? data.elapsed_ms;

            $("metaModel").textContent = data.model_used || data.model || "";

            const catEl = $("badgeCategory");
            catEl.textContent = `category: ${category}`;

            const sevEl = $("badgeSeverity");
            sevEl.className = "meta-pill " + (severity === "critical" || severity === "high" ? "danger" : severity === "medium" ? "warn" : "");
            sevEl.textContent = `severity: ${severity}`;

            const cacheEl = $("badgeCache");
            cacheEl.className = "meta-pill " + (isCacheHit ? "ok" : "");
            cacheEl.textContent = `cache: ${isCacheHit ? (data.cache_layer || "hit") : "miss"}`;

            const citeEl = $("badgeCitations");
            if (totalCitations > 0) {
                citeEl.className = "meta-pill " + (verifiedCount === totalCitations ? "ok" : "warn");
                citeEl.textContent = `citations: ${verifiedCount}/${totalCitations} verified`;
            } else {
                citeEl.className = "meta-pill " + (data.model_used === "guardrail-blocked" ? "danger" : "");
                citeEl.textContent = data.model_used === "guardrail-blocked" ? "citations: blocked" : "citations: 0";
            }

            const latEl = $("badgeLatency");
            latEl.className = "meta-pill " + (latencyMs != null && latencyMs < 100 ? "ok" : "");
            latEl.textContent = latencyMs != null ? `latency: ${latencyMs} ms` : "latency: —";
        }

        function renderResult(data) {
            LAST_RESULT = data;
            $("empty-state").style.display = "none";
            $("result-content").style.display = "block";
            $("meta-request").textContent = data.request_id;
            renderMetaBadges(data);

            $("redact-count").textContent = `${data.redaction_count} secret(s)/PII scrubbed`;
            $("redacted-preview").innerHTML = highlightRedactions(data.redacted_log_preview || "");
            $("root-cause").textContent = data.root_cause;
            $("remediation-steps").innerHTML = (data.remediation_steps || [])
                .map((step) => `<li>${escapeHtml(step)}</li>`)
                .join("");

            if (data.verification_command) {
                $("verify-cmd-section").style.display = "block";
                $("verification-command").textContent = data.verification_command;
            } else {
                $("verify-cmd-section").style.display = "none";
            }

            $("citations-status").textContent = data.all_citations_verified ? "all verified" : "unverified";
            $("citations-status").style.color = data.all_citations_verified ? "#86efac" : "#fde047";

            $("citations-list").innerHTML = (data.citations || [])
                .map((c) => `
          <div class="citation">
            <div class="citation-head">
              <span>${escapeHtml(c.source_file)} &mdash; ${escapeHtml(c.section)}</span>
              ${badge(c.verified ? "verified" : "failed", c.verified ? "ok" : "danger")}
            </div>
            <blockquote>${escapeHtml(c.quote)}</blockquote>
          </div>
        `).join("") || '<div class="hint">No citations returned.</div>';
        }

        async function runDiagnose() {
            const btn = $("btn-diagnose");
            const err = $("error-banner");
            err.style.display = "none";

            const payload = {
                customer_id: $("customer-id").value.trim(),
                environment: $("environment").value,
                raw_log: $("raw-log").value.trim()
            };
            const hint = $("hint").value;
            if (hint) payload.integration_hint = hint;

            if (!payload.customer_id || payload.raw_log.length < 10) {
                err.textContent = "Enter a Customer ID and a setup log of at least 10 characters.";
                err.style.display = "block";
                return;
            }

            btn.disabled = true;
            btn.textContent = "Scanning...";
            document.body.classList.add("is-scanning");
            $("empty-state").style.display = "none";
            $("result-content").style.display = "none";
            $("scanning-state").style.display = "flex";
            $("scan-stage").textContent = "Initializing LangGraph pipeline...";
            resetStepper();

            const NODE_LABELS = {
                redact: "Node 1/6: Redacting secrets & PII...",
                cache_lookup: "Node 2/6: Checking exact & semantic cache...",
                triage: "Node 3/6: Fast triage classifying blocker...",
                retrieve: "Node 4/6: Hybrid RAG searching setup docs...",
                sso_specialist: "Node 5/6: SSO Specialist diagnosing...",
                webhooks_specialist: "Node 5/6: Webhooks Specialist diagnosing...",
                api_auth_specialist: "Node 5/6: API Auth Specialist diagnosing...",
                cors_network_specialist: "Node 5/6: Network Specialist diagnosing...",
                general_specialist: "Node 5/6: Specialist diagnosing...",
                verify_citations: "Node 6/6: Verifying doc quotes in Python...",
                cache_store: "Saving verified answer to cache..."
            };

            const t0 = performance.now();
            try {
                const res = await apiFetch("/diagnose/stream", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(payload)
                });
                if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);

                const reader = res.body.getReader();
                const decoder = new TextDecoder();
                let buffer = "";
                let data = null;
                let streamTimings = {};

                while (true) {
                    const { value, done } = await reader.read();
                    if (done) break;
                    buffer += decoder.decode(value, { stream: true });
                    const frames = buffer.split("\n\n");
                    buffer = frames.pop() || "";

                    for (const frame of frames) {
                        const line = frame.split("\n").find((l) => l.startsWith("data: "));
                        if (!line) continue;
                        const evt = JSON.parse(line.slice(6));
                        if (evt.event === "stage") {
                            $("scan-stage").textContent = NODE_LABELS[evt.node] || `Running ${evt.node}...`;
                            const stepKey = NODE_TO_STEP[evt.node];
                            if (stepKey) {
                                streamTimings[stepKey] = (streamTimings[stepKey] || 0) + (evt.elapsed_ms ?? 0);
                            }
                        } else if (evt.event === "result") {
                            data = evt.data;
                            if (evt.stage_timings_ms) streamTimings = evt.stage_timings_ms;
                        }
                    }
                }

                if (!data) throw new Error("Stream ended without diagnosis payload.");
                data._latency_ms = Math.round(performance.now() - t0);
                data._stage_timings_ms = streamTimings;
                renderResult(data);
                finalizeStepperFromResult(data);
                saveToHistory(data);
                await loadStats();
            } catch (e) {
                $("empty-state").style.display = "flex";
                err.textContent = e.message || "Stream failed.";
                err.style.display = "block";
            } finally {
                document.body.classList.remove("is-scanning");
                $("scanning-state").style.display = "none";
                btn.disabled = false;
                btn.textContent = "Diagnose Blocker";
            }
        }

        document.querySelectorAll("[data-sample]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const s = SAMPLES[btn.dataset.sample];
                $("customer-id").value = s.customer_id;
                $("raw-log").value = s.log;
                $("hint").value = "";
            });
        });

        $("btn-diagnose").addEventListener("click", runDiagnose);
        $("raw-log").addEventListener("keydown", (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === "Enter") runDiagnose();
        });

        $("btn-reindex").addEventListener("click", async () => {
            const btn = $("btn-reindex");
            btn.disabled = true;
            btn.textContent = "Reindexing...";
            try {
                const res = await apiFetch("/docs/reindex", { method: "POST" });
                if (!res.ok) throw new Error(await res.text());
                await loadHealth();
                await loadStats();
            } catch (err) {
                alert("Reindex failed: " + (err.message || err));
            } finally {
                btn.disabled = false;
                btn.textContent = "Reindex Docs";
            }
        });

        $("btn-copy-cmd").addEventListener("click", async () => {
            const cmd = $("verification-command").textContent;
            if (!cmd) return;
            await navigator.clipboard.writeText(cmd);
            $("btn-copy-cmd").textContent = "Copied";
            setTimeout(() => { $("btn-copy-cmd").textContent = "Copy"; }, 1200);
        });

        $("raw-log").value = SAMPLES.webhooks.log;
        // Drag-and-drop + file picker for .log / .txt / .json
        function loadLogFile(file) {
            if (!file) return;
            const reader = new FileReader();
            reader.onload = (ev) => {
                $("raw-log").value = String(ev.target.result || "").slice(0, 49000);
                if (!$("customer-id").value.trim()) {
                    $("customer-id").value = file.name.replace(/\.[^.]+$/, "");
                }
            };
            reader.readAsText(file);
        }

        const rawLogEl = $("raw-log");
        ["dragenter", "dragover"].forEach((evt) =>
            rawLogEl.addEventListener(evt, (e) => { e.preventDefault(); rawLogEl.classList.add("drag-over"); })
        );
        ["dragleave", "drop"].forEach((evt) =>
            rawLogEl.addEventListener(evt, (e) => { e.preventDefault(); rawLogEl.classList.remove("drag-over"); })
        );
        rawLogEl.addEventListener("drop", (e) => loadLogFile(e.dataTransfer?.files?.[0]));
        $("log-file-input").addEventListener("change", (e) => loadLogFile(e.target.files?.[0]));

        // Copy ready-to-send Markdown ticket reply (Zendesk / Jira / Slack)
        $("btn-copy-reply").addEventListener("click", async () => {
            if (!LAST_RESULT) return;
            const d = LAST_RESULT;
            const steps = (d.remediation_steps || []).map((s, i) => `${i + 1}. ${s}`).join("\n");
            const cite = (d.citations || [])
                .map((c) => `- **${c.source_file}** (${c.section}): "${c.quote}"`)
                .join("\n");
            const md = [
                `### Onboarding Diagnosis (${d.category.toUpperCase()} · ${d.severity.toUpperCase()})`,
                `**Root Cause:** ${d.root_cause}`,
                ``,
                `**Remediation Steps:**\n${steps}`,
                d.verification_command ? `\n**Verification Command:**\n\`\`\`bash\n${d.verification_command}\n\`\`\`` : "",
                cite ? `\n**Verified References:**\n${cite}` : "",
            ].filter(Boolean).join("\n");
            await navigator.clipboard.writeText(md);
            $("btn-copy-reply").textContent = "Copied Reply!";
            setTimeout(() => { $("btn-copy-reply").textContent = "Copy Ticket Reply"; }, 1400);
        });

        // Export full diagnosis JSON
        $("btn-export-json").addEventListener("click", () => {
            if (!LAST_RESULT) return;
            const blob = new Blob([JSON.stringify(LAST_RESULT, null, 2)], { type: "application/json" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${LAST_RESULT.request_id || "diagnosis"}.json`;
            a.click();
            URL.revokeObjectURL(url);
        });

        const HISTORY_KEY = "onboarding_blocker_history_v1";

        function getHistory() {
            try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); }
            catch (_) { return []; }
        }

        function saveToHistory(data) {
            const items = [data, ...getHistory().filter((x) => x.request_id !== data.request_id)].slice(0, 10);
            localStorage.setItem(HISTORY_KEY, JSON.stringify(items));
            renderHistory();
        }

        function renderHistory() {
            const items = getHistory();
            if (!items.length) {
                $("history-section").style.display = "none";
                return;
            }
            $("history-section").style.display = "block";
            $("history-list").innerHTML = items.map((item, idx) => `
        <button type="button" class="history-item" data-hidx="${idx}">
          <span class="h-top">
            <span>${escapeHtml(item.category)} · ${escapeHtml(item.severity)}</span>
            <span>${item.cache_hit ? "HIT" : "LIVE"}</span>
          </span>
          <span class="h-sub">${escapeHtml(item.customer_id)} — ${escapeHtml((item.error_codes || []).join(", ") || item.request_id)}</span>
        </button>
      `).join("");

            document.querySelectorAll("[data-hidx]").forEach((btn) => {
                btn.addEventListener("click", () => {
                    const entry = items[Number(btn.dataset.hidx)];
                    if (entry) {
                        renderResult(entry);
                        finalizeStepperFromResult(entry);
                        window.scrollTo({ top: 0, behavior: "smooth" });
                    }
                });
            });
        }

        $("btn-clear-history").addEventListener("click", () => {
            localStorage.removeItem(HISTORY_KEY);
            renderHistory();
        });

        const docsModal = document.getElementById("docsModal");
        const manageDocsBtn = document.getElementById("manageDocsBtn");
        const closeDocsModal = document.getElementById("closeDocsModal");
        const docsList = document.getElementById("docsList");
        const docUploadInput = document.getElementById("docUploadInput");
        const modalReindexBtn = document.getElementById("modalReindexBtn");

        async function loadDocsList() {
            docsList.textContent = "Loading...";
            try {
                const res = await apiFetch("/docs/list");
                if (!res.ok) throw new Error(await res.text());
                const data = await res.json();
                docsList.innerHTML = "";

                if (!data.files.length) {
                    docsList.textContent = "No markdown docs indexed.";
                    return;
                }

                for (const file of data.files) {
                    const row = document.createElement("div");
                    row.className = "doc-row";

                    const info = document.createElement("div");
                    const name = document.createElement("div");
                    name.textContent = file.filename;
                    const meta = document.createElement("div");
                    meta.className = "doc-meta";
                    meta.textContent = `${file.chunks} chunks · ${file.sections} sections · ${file.size_kb} KB`;
                    info.append(name, meta);

                    const del = document.createElement("button");
                    del.type = "button";
                    del.className = "btn-danger-sm";
                    del.textContent = "Delete";
                    del.addEventListener("click", async () => {
                        if (!confirm(`Delete ${file.filename}?`)) return;
                        try {
                            const dRes = await apiFetch(`/docs/${encodeURIComponent(file.filename)}`, { method: "DELETE" });
                            if (!dRes.ok) throw new Error(await dRes.text());
                            await loadDocsList();
                            await loadHealth();
                            await loadStats();
                        } catch (err) {
                            alert("Delete failed: " + (err.message || err));
                        }
                    });

                    row.append(info);
                    if (SESSION.role === "admin") row.append(del);
                    docsList.appendChild(row);
                }
            } catch (err) {
                docsList.textContent = "Failed to load docs: " + (err.message || err);
            }
        }

        manageDocsBtn?.addEventListener("click", () => {
            docsModal.classList.remove("hidden");
            loadDocsList();
        });
        closeDocsModal?.addEventListener("click", () => docsModal.classList.add("hidden"));
        docsModal?.addEventListener("click", (e) => {
            if (e.target === docsModal) docsModal.classList.add("hidden");
        });

        docUploadInput?.addEventListener("change", async (e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            try {
                const content = await file.text();
                const res = await apiFetch("/docs/upload", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ filename: file.name, content })
                });
                if (!res.ok) throw new Error(await res.text());
                await loadDocsList();
                await loadHealth();
                await loadStats();
            } catch (err) {
                alert("Doc upload failed: " + (err.message || err));
            } finally {
                docUploadInput.value = "";
            }
        });

        modalReindexBtn?.addEventListener("click", async () => {
            modalReindexBtn.disabled = true;
            modalReindexBtn.textContent = "Reindexing...";
            try {
                const res = await apiFetch("/docs/reindex", { method: "POST" });
                if (!res.ok) throw new Error(await res.text());
                await loadDocsList();
                await loadHealth();
                await loadStats();
            } catch (err) {
                alert("Reindex failed: " + (err.message || err));
            } finally {
                modalReindexBtn.disabled = false;
                modalReindexBtn.textContent = "Reindex All";
            }
        });

        loadSession();
        loadHealth();
        loadStats();
        renderHistory();