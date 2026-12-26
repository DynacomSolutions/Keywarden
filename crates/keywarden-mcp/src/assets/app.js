"use strict";

(function () {
  const banner = document.getElementById("banner");
  const authForm = document.getElementById("auth-form");
  const authTokenInput = document.getElementById("auth-token-input");
  const authClearBtn = document.getElementById("auth-clear-btn");
  const authStatus = document.getElementById("auth-status");
  const healthRow = document.getElementById("health-row");
  const nodesRow = document.getElementById("nodes-row");
  const approvalsList = document.getElementById("approvals-list");
  const grantsList = document.getElementById("grants-list");
  const refreshBtn = document.getElementById("refresh-btn");
  const revokeAllBtn = document.getElementById("revoke-all-btn");

  const TOKEN_STORAGE_KEY = "keywarden_owner_bearer_token";

  function getBearerToken() {
    try {
      return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
    } catch (_) {
      return "";
    }
  }

  function setBearerToken(token) {
    try {
      if (token) {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
      } else {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch (_) {
      // sessionStorage may be disabled in restricted browsing contexts.
    }
    updateAuthStatus();
  }

  function updateAuthStatus() {
    if (!authStatus) return;
    authStatus.textContent = getBearerToken()
      ? "Owner token loaded in this browser tab session."
      : "Sign in with the configured owner bearer token to load cards and take actions.";
  }

  function authHeaders(extra) {
    const headers = Object.assign({}, extra || {});
    const token = getBearerToken();
    if (token) {
      headers.Authorization = "Bearer " + token;
    }
    return headers;
  }

  function showBanner(text) {
    banner.textContent = text;
    banner.classList.remove("hidden");
  }

  function clearNode(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function formatTarget(target) {
    if (!target) return "(none)";
    const parts = [];
    if (Array.isArray(target.nodes) && target.nodes.length > 0) {
      parts.push("nodes=" + target.nodes.join(","));
    }
    if (target.namespace) parts.push("namespace=" + target.namespace);
    if (target.tenant) parts.push("tenant=" + target.tenant);
    if (target.secret) parts.push("secret=" + target.secret);
    if (target.account) parts.push("account=" + target.account);
    if (target.scope) parts.push("scope=" + target.scope);
    return parts.length > 0 ? parts.join(", ") : "(unspecified)";
  }

  const GRANT_SCOPE_OPTIONS = [
    { value: "thread", label: "This thread only" },
    { value: "thread_and_children", label: "This thread and all child threads" },
    { value: "thread_to_thread", label: "Specific target thread(s)" }
  ];

  function formatGrantScope(scope) {
    if (!scope) {
      return "unknown";
    }
    const match = GRANT_SCOPE_OPTIONS.find(function (opt) {
      return opt.value === scope;
    });
    return match ? match.label + " (" + match.value + ")" : String(scope);
  }

  function makeMeta(label, value) {
    const p = document.createElement("div");
    p.className = "meta-line";
    const strong = document.createElement("strong");
    strong.textContent = label + ": ";
    p.appendChild(strong);
    p.appendChild(document.createTextNode(String(value)));
    return p;
  }

  async function postJson(path, payload) {
    const res = await fetch(path, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload || {})
    });
    const data = await res.json().catch(function () { return {}; });
    if (!res.ok) {
      throw new Error(data.error || ("Request failed with status " + res.status));
    }
    return data;
  }

  function renderStatus(status) {
    clearNode(healthRow);
    const items = [
      ["Broker", status.broker_health],
      ["Signer", status.signer_health]
    ];
    items.forEach(function (pair) {
      const span = document.createElement("span");
      const healthy = Boolean(pair[1] && pair[1].healthy);
      span.className = "badge " + (healthy ? "badge-ok" : "badge-danger");
      span.textContent = pair[0] + ": " + (healthy ? "healthy" : "unhealthy") + " (" + (pair[1] ? pair[1].detail : "") + ")";
      healthRow.appendChild(span);
    });
    const nodes = Array.isArray(status.attested_nodes) && status.attested_nodes.length > 0
      ? status.attested_nodes.join(", ")
      : "(none)";
    nodesRow.textContent = "Attested nodes: " + nodes;
  }

  function renderApprovals(approvals, approvalQueueSupported) {
    clearNode(approvalsList);
    if (approvalQueueSupported === false) {
      const unsupported = document.createElement("div");
      unsupported.className = "meta-line";
      unsupported.textContent = "Approval queue not supported by this broker.";
      approvalsList.appendChild(unsupported);
      return;
    }
    if (!Array.isArray(approvals) || approvals.length === 0) {
      const empty = document.createElement("div");
      empty.className = "meta-line";
      empty.textContent = "No approval requests.";
      approvalsList.appendChild(empty);
      return;
    }
    approvals.forEach(function (card) {
      const box = document.createElement("article");
      box.className = "card";
      box.id = "request-" + card.request_id;

      const header = document.createElement("div");
      header.className = "card-header";
      const title = document.createElement("strong");
      title.textContent = card.request_id + " (" + card.kind + ")";
      const badge = document.createElement("span");
      badge.className = "badge " + (card.status === "approved" ? "badge-ok" : card.status === "pending" ? "badge-warn" : "badge-danger");
      badge.textContent = card.status;
      header.appendChild(title);
      header.appendChild(badge);
      box.appendChild(header);

      box.appendChild(makeMeta("Pod / Session", card.pod + " / " + card.session));
      box.appendChild(makeMeta("Target", formatTarget(card.target)));
      box.appendChild(makeMeta("Scope", formatGrantScope(card.grant_scope)));
      if (card.thread_id) {
        box.appendChild(makeMeta("Thread", card.thread_id));
      }
      if (Array.isArray(card.target_threads) && card.target_threads.length > 0) {
        box.appendChild(makeMeta("Target threads", card.target_threads.join(", ")));
      }
      box.appendChild(makeMeta("Reason", card.reason));
      box.appendChild(makeMeta("Risk", card.risk_summary));
      const durationSummary = card.max_duration_minutes != null
        ? card.duration_cap_minutes + " min (max " + card.max_duration_minutes + " min)"
        : card.duration_cap_minutes + " min (no max limit)";
      box.appendChild(makeMeta("Duration", durationSummary));

      if (card.status === "pending") {
        const actions = document.createElement("div");
        actions.className = "actions-row";

        const label = document.createElement("label");
        label.textContent = "Cap (min): ";
        const input = document.createElement("input");
        input.type = "number";
        input.min = "1";
        if (card.max_duration_minutes != null) {
          input.max = String(card.max_duration_minutes);
        }
        input.value = String(card.duration_cap_minutes || card.requested_minutes || 15);
        input.className = "duration-input";
        label.appendChild(input);
        actions.appendChild(label);

        const scopeLabel = document.createElement("label");
        scopeLabel.textContent = "Scope: ";
        const scopeSelect = document.createElement("select");
        scopeSelect.className = "scope-select";
        GRANT_SCOPE_OPTIONS.forEach(function (opt) {
          const option = document.createElement("option");
          option.value = opt.value;
          option.textContent = opt.label;
          scopeSelect.appendChild(option);
        });
        const initialScope = GRANT_SCOPE_OPTIONS.some(function (opt) {
          return opt.value === card.grant_scope;
        }) ? card.grant_scope : "thread";
        scopeSelect.value = initialScope;
        scopeLabel.appendChild(scopeSelect);
        actions.appendChild(scopeLabel);

        const targetsLabel = document.createElement("label");
        targetsLabel.className = "target-threads-field" + (initialScope === "thread_to_thread" ? "" : " hidden");
        targetsLabel.textContent = "Target threads: ";
        const targetsInput = document.createElement("input");
        targetsInput.type = "text";
        targetsInput.className = "target-threads-input";
        targetsInput.placeholder = "thread-a, thread-b";
        if (Array.isArray(card.target_threads) && card.target_threads.length > 0) {
          targetsInput.value = card.target_threads.join(", ");
        }
        targetsLabel.appendChild(targetsInput);
        actions.appendChild(targetsLabel);

        scopeSelect.addEventListener("change", function () {
          if (scopeSelect.value === "thread_to_thread") {
            targetsLabel.classList.remove("hidden");
          } else {
            targetsLabel.classList.add("hidden");
          }
        });

        const allowBtn = document.createElement("button");
        allowBtn.type = "button";
        allowBtn.className = "btn btn-primary";
        allowBtn.textContent = "Allow";
        allowBtn.addEventListener("click", async function () {
          try {
            const mins = parseInt(input.value, 10);
            const selectedScope = scopeSelect.value || "thread";
            const targetThreads = selectedScope === "thread_to_thread"
              ? targetsInput.value
                  .split(",")
                  .map(function (item) { return item.trim(); })
                  .filter(function (item) { return item.length > 0; })
              : [];
            const payload = {
              minutes: Number.isFinite(mins) ? mins : card.duration_cap_minutes,
              grant_scope: selectedScope,
              target_threads: targetThreads
            };
            if (card.thread_id) {
              payload.thread_id = card.thread_id;
            }
            await postJson("/api/requests/" + encodeURIComponent(card.request_id) + "/approve", payload);
            showBanner("Approved " + card.request_id + ".");
            await loadCards();
          } catch (err) {
            showBanner("Approve failed: " + err.message);
          }
        });
        actions.appendChild(allowBtn);

        const denyBtn = document.createElement("button");
        denyBtn.type = "button";
        denyBtn.className = "btn btn-danger";
        denyBtn.textContent = "Deny";
        denyBtn.addEventListener("click", async function () {
          try {
            await postJson("/api/requests/" + encodeURIComponent(card.request_id) + "/deny", {});
            showBanner("Denied " + card.request_id + ".");
            await loadCards();
          } catch (err) {
            showBanner("Deny failed: " + err.message);
          }
        });
        actions.appendChild(denyBtn);
        box.appendChild(actions);
      }

      approvalsList.appendChild(box);
    });
  }

  function renderGrants(grants) {
    clearNode(grantsList);
    if (!Array.isArray(grants) || grants.length === 0) {
      const empty = document.createElement("div");
      empty.className = "meta-line";
      empty.textContent = "No active grants.";
      grantsList.appendChild(empty);
      return;
    }
    grants.forEach(function (grant) {
      const box = document.createElement("article");
      box.className = "card";

      const header = document.createElement("div");
      header.className = "card-header";
      const title = document.createElement("strong");
      title.textContent = grant.grant_id + " (" + grant.kind + ")";
      const badge = document.createElement("span");
      badge.className = "badge badge-ok";
      badge.textContent = grant.remaining_seconds + "s left";
      header.appendChild(title);
      header.appendChild(badge);
      box.appendChild(header);

      box.appendChild(makeMeta("Target", formatTarget(grant.target)));
      box.appendChild(makeMeta("Scope", formatGrantScope(grant.grant_scope)));
      if (grant.thread_id) {
        box.appendChild(makeMeta("Thread", grant.thread_id));
      }
      if (Array.isArray(grant.target_threads) && grant.target_threads.length > 0) {
        box.appendChild(makeMeta("Target threads", grant.target_threads.join(", ")));
      }
      box.appendChild(makeMeta("Expires", grant.expires_at));
      box.appendChild(makeMeta("Issuer / Approver", (grant.issuer || "unknown") + " / " + (grant.approver || "unknown")));

      const actions = document.createElement("div");
      actions.className = "actions-row";
      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-danger";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", async function () {
        try {
          const res = await postJson("/api/grants/" + encodeURIComponent(grant.grant_id) + "/revoke", {});
          const detail = res && res.card && res.card.message;
          showBanner(detail || ("Revocation submitted for " + grant.grant_id + "."));
          await loadCards();
        } catch (err) {
          showBanner("Revoke failed: " + err.message);
        }
      });
      actions.appendChild(revokeBtn);
      box.appendChild(actions);

      grantsList.appendChild(box);
    });
  }

  async function loadCards() {
    if (!getBearerToken()) {
      updateAuthStatus();
      return;
    }
    try {
      const res = await fetch("/api/cards", {
        headers: authHeaders({ Accept: "application/json" })
      });
      if (res.status === 401) {
        throw new Error("Unauthorized (check owner bearer token)");
      }
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      const data = await res.json();
      if (data.status) {
        renderStatus(data.status);
        renderGrants(data.status.grants || []);
      }
      renderApprovals(data.approvals || [], data.approval_queue_supported !== false);
    } catch (err) {
      showBanner("Failed to load cards: " + err.message);
    }
  }

  if (authForm) {
    authForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      const candidate = authTokenInput ? authTokenInput.value.trim() : "";
      if (!candidate) {
        showBanner("Enter a non-empty owner bearer token.");
        return;
      }
      setBearerToken(candidate);
      if (authTokenInput) {
        authTokenInput.value = "";
      }
      showBanner("Owner token saved for this tab session.");
      await loadCards();
    });
  }

  if (authClearBtn) {
    authClearBtn.addEventListener("click", function () {
      setBearerToken("");
      clearNode(healthRow);
      clearNode(approvalsList);
      clearNode(grantsList);
      nodesRow.textContent = "";
      showBanner("Signed out.");
    });
  }

  refreshBtn.addEventListener("click", function () {
    loadCards();
  });

  revokeAllBtn.addEventListener("click", async function () {
    try {
      const res = await postJson("/api/grants/all/revoke", {});
      const detail = res && res.card && res.card.message ? " " + res.card.message : "";
      showBanner("Revoked active grants owned by this pod." + detail);
      await loadCards();
    } catch (err) {
      showBanner("Revoke all failed: " + err.message);
    }
  });

  updateAuthStatus();
  loadCards();
})();
