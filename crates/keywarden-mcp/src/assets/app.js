"use strict";

(function () {
  const banner = document.getElementById("banner");
  const healthRow = document.getElementById("health-row");
  const nodesRow = document.getElementById("nodes-row");
  const approvalsList = document.getElementById("approvals-list");
  const grantsList = document.getElementById("grants-list");
  const refreshBtn = document.getElementById("refresh-btn");
  const revokeAllBtn = document.getElementById("revoke-all-btn");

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
      headers: { "Content-Type": "application/json" },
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

  function renderApprovals(approvals) {
    clearNode(approvalsList);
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
      box.appendChild(makeMeta("Reason", card.reason));
      box.appendChild(makeMeta("Risk", card.risk_summary));
      box.appendChild(makeMeta("Duration", card.duration_cap_minutes + " min (max " + card.max_duration_minutes + " min)"));

      if (card.status === "pending") {
        const actions = document.createElement("div");
        actions.className = "actions-row";

        const label = document.createElement("label");
        label.textContent = "Cap (min): ";
        const input = document.createElement("input");
        input.type = "number";
        input.min = "1";
        input.max = String(card.max_duration_minutes || 60);
        input.value = String(card.duration_cap_minutes || card.requested_minutes || 15);
        input.className = "duration-input";
        label.appendChild(input);
        actions.appendChild(label);

        const allowBtn = document.createElement("button");
        allowBtn.type = "button";
        allowBtn.className = "btn btn-primary";
        allowBtn.textContent = "Allow";
        allowBtn.addEventListener("click", async function () {
          try {
            const mins = parseInt(input.value, 10);
            await postJson("/api/requests/" + encodeURIComponent(card.request_id) + "/approve", {
              approver: "owner",
              minutes: Number.isFinite(mins) ? mins : card.duration_cap_minutes
            });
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
            await postJson("/api/requests/" + encodeURIComponent(card.request_id) + "/deny", {
              approver: "owner"
            });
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
      box.appendChild(makeMeta("Expires", grant.expires_at));
      box.appendChild(makeMeta("Issuer / Approver", grant.issuer + " / " + grant.approver));

      const actions = document.createElement("div");
      actions.className = "actions-row";
      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-danger";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", async function () {
        try {
          await postJson("/api/grants/" + encodeURIComponent(grant.grant_id) + "/revoke", {});
          showBanner("Revoked " + grant.grant_id + ".");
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
    try {
      const res = await fetch("/api/cards", { headers: { Accept: "application/json" } });
      if (!res.ok) {
        throw new Error("HTTP " + res.status);
      }
      const data = await res.json();
      if (data.status) {
        renderStatus(data.status);
        renderGrants(data.status.grants || []);
      }
      renderApprovals(data.approvals || []);
    } catch (err) {
      showBanner("Failed to load cards: " + err.message);
    }
  }

  refreshBtn.addEventListener("click", function () {
    loadCards();
  });

  revokeAllBtn.addEventListener("click", async function () {
    try {
      await postJson("/api/grants/all/revoke", {});
      showBanner("Revoked all active grants.");
      await loadCards();
    } catch (err) {
      showBanner("Revoke all failed: " + err.message);
    }
  });

  loadCards();
})();
