"use strict";

const API = "/api/v1";
const state = {
  token: sessionStorage.getItem("cipher.access_token"),
  user: null,
  selectedCase: null,
  selectedEvidence: null,
};

const byId = (id) => document.getElementById(id);
const formValue = (form, name) => new FormData(form).get(name);
const canWrite = () => state.user && ["ADMIN", "INVESTIGATOR"].includes(state.user.role);

function setMessage(message, isError = false) {
  const target = byId("app-message");
  target.textContent = message || "";
  target.classList.toggle("is-error", Boolean(isError));
  target.classList.toggle("is-visible", Boolean(message));
}

function setLoginError(message) {
  byId("login-error").textContent = message || "";
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.token) headers.set("Authorization", "Bearer " + state.token);
  if (options.body) headers.set("Content-Type", "application/json");
  const response = await fetch(API + path, { ...options, headers });
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) {
    if (response.status === 401 && state.token) signOut(false);
    const detail = data && data.detail;
    const message = Array.isArray(detail)
      ? detail.map((item) => item.msg).join("; ")
      : (typeof detail === "string" ? detail : "Request failed (" + response.status + ")");
    throw new Error(message);
  }
  return data;
}

function showWorkspace(visible) {
  byId("login-panel").hidden = visible;
  byId("workspace").hidden = !visible;
  byId("account-area").hidden = !visible;
}

function appendText(parent, tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text == null ? "" : String(text);
  if (className) node.className = className;
  parent.append(node);
  return node;
}

function formatDate(value) {
  if (!value) return "Not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function roleCanReadAudit() {
  return state.user && ["ADMIN", "AUDITOR"].includes(state.user.role);
}

function applyRoleVisibility() {
  byId("case-form").hidden = !canWrite();
  byId("evidence-form").hidden = !canWrite() || !state.selectedCase;
  byId("transfer-form").hidden = !canWrite() || !state.selectedEvidence;
  byId("admin-section").hidden = state.user.role !== "ADMIN";
  byId("audit-section").hidden = !roleCanReadAudit();
}

async function enterWorkspace(user) {
  state.user = user;
  byId("account-label").textContent = user.display_name + " · " + user.role;
  byId("metric-role").textContent = user.role;
  byId("metric-identity").textContent = user.email;
  showWorkspace(true);
  applyRoleVisibility();
  await loadCases();
  if (user.role === "ADMIN") await loadUsers();
}

async function loadCases() {
  const params = new URLSearchParams();
  const q = byId("filter-q").value.trim();
  const status = byId("filter-status").value;
  const priority = byId("filter-priority").value;
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (priority) params.set("priority", priority);
  try {
    const suffix = params.size ? "?" + params.toString() : "";
    const cases = await api("/cases" + suffix);
    byId("metric-cases").textContent = String(cases.length);
    renderCases(cases);
  } catch (error) {
    setMessage(error.message, true);
  }
}

function renderCases(cases) {
  const list = byId("case-list");
  list.replaceChildren();
  if (!cases.length) {
    appendText(list, "p", "No cases match the current filters.", "empty-state");
    return;
  }
  for (const item of cases) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "case-item" + (state.selectedCase && state.selectedCase.id === item.id ? " is-selected" : "");
    const head = document.createElement("span");
    head.className = "case-item-head";
    appendText(head, "strong", item.reference);
    appendText(head, "span", item.priority, "priority priority-" + item.priority.toLowerCase());
    button.append(head);
    appendText(button, "span", item.title, "case-item-title");
    appendText(button, "span", item.incident_type + " · " + item.status, "case-item-meta");
    button.addEventListener("click", () => selectCase(item));
    list.append(button);
  }
}

async function selectCase(item) {
  state.selectedCase = item;
  state.selectedEvidence = null;
  byId("selected-case-content").hidden = false;
  byId("selected-case-title").textContent = item.title;
  byId("selected-case-reference").textContent = item.reference + " · " + item.id;
  byId("selected-case-status").textContent = item.status;
  byId("case-description").textContent = item.summary || "No case summary has been provided.";
  byId("custody-section").hidden = true;
  applyRoleVisibility();
  await loadEvidence();
  await loadCases();
}

async function loadEvidence() {
  if (!state.selectedCase) return;
  try {
    const evidence = await api("/cases/" + encodeURIComponent(state.selectedCase.id) + "/evidence");
    byId("metric-evidence").textContent = String(evidence.length);
    byId("evidence-count").textContent = evidence.length + " records";
    const list = byId("evidence-list");
    list.replaceChildren();
    if (!evidence.length) {
      appendText(list, "p", "No evidence has been registered for this case.", "empty-state");
      return;
    }
    for (const record of evidence) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "evidence-item";
      appendText(button, "strong", record.reference);
      appendText(button, "span", record.description, "evidence-description");
      appendText(button, "span", record.media_type + " · " + record.size_bytes.toLocaleString() + " bytes", "case-item-meta");
      button.addEventListener("click", () => selectEvidence(record));
      list.append(button);
    }
  } catch (error) {
    setMessage(error.message, true);
  }
}

async function selectEvidence(record) {
  state.selectedEvidence = record;
  byId("custody-section").hidden = false;
  byId("custody-title").textContent = "Custody history · " + record.reference;
  await loadCustodyChain();
  applyRoleVisibility();
}

async function loadCustodyChain() {
  if (!state.selectedEvidence) return;
  try {
    const chain = await api("/evidence/" + encodeURIComponent(state.selectedEvidence.id) + "/custody-chain");
    const validity = byId("chain-validity");
    validity.textContent = chain.chain_valid ? "Integrity verified" : "Integrity failure";
    validity.className = "tag " + (chain.chain_valid ? "tag-success" : "tag-danger");
    const list = byId("custody-events");
    list.replaceChildren();
    for (const event of chain.events) {
      const entry = document.createElement("article");
      entry.className = "timeline-entry";
      appendText(entry, "strong", "Event " + event.sequence_no + " · " + event.action);
      appendText(entry, "span", formatDate(event.occurred_at), "case-item-meta");
      appendText(entry, "p", "Custodian: " + (event.from_custodian || "Initial collection") + " → " + event.to_custodian);
      appendText(entry, "p", "Recorded actor: " + event.actor + (event.note ? " · " + event.note : ""), "timeline-note");
      appendText(entry, "small", "HMAC " + event.event_hash, "hash-preview");
      list.append(entry);
    }
    const transfer = byId("transfer-form");
    transfer.elements.from_custodian.value = chain.current_custodian || "";
    transfer.elements.to_custodian.value = "";
    transfer.elements.note.value = "";
    transfer.hidden = !canWrite() || !chain.chain_valid;
  } catch (error) {
    setMessage(error.message, true);
  }
}

async function loadUsers() {
  try {
    const users = await api("/users");
    const list = byId("user-list");
    list.replaceChildren();
    if (!users.length) appendText(list, "p", "No user accounts exist.", "empty-state");
    for (const user of users) {
      const row = document.createElement("div");
      row.className = "user-row";
      const description = document.createElement("div");
      appendText(description, "strong", user.display_name);
      appendText(description, "span", user.email + " · " + user.role, "case-item-meta");
      row.append(description);
      appendText(
        row,
        "span",
        user.is_active ? "ACTIVE" : "DISABLED",
        user.is_active ? "user-state" : "user-state is-disabled"
      );
      if (user.id !== state.user.id) {
        const action = document.createElement("button");
        action.type = "button";
        action.className = "button button-quiet";
        action.textContent = user.is_active ? "Disable" : "Enable";
        action.addEventListener("click", async () => {
          try {
            await api("/users/" + encodeURIComponent(user.id), {
              method: "PATCH",
              body: JSON.stringify({ is_active: !user.is_active }),
            });
            setMessage(user.email + (user.is_active ? " disabled." : " enabled."));
            await loadUsers();
          } catch (error) {
            setMessage(error.message, true);
          }
        });
        row.append(action);
      }
      list.append(row);
    }
  } catch (error) {
    setMessage(error.message, true);
  }
}

async function loadAudit() {
  try {
    const events = await api("/audit-events?limit=50&offset=0");
    const list = byId("audit-list");
    list.replaceChildren();
    if (!events.length) appendText(list, "p", "No application audit events exist yet.", "empty-state");
    for (const event of events) {
      const row = document.createElement("article");
      row.className = "audit-row";
      appendText(row, "strong", event.action);
      appendText(row, "span", event.actor_label + " · " + event.resource_type + " · " + formatDate(event.occurred_at), "case-item-meta");
      appendText(row, "small", "Sequence " + event.sequence_no + " · HMAC " + event.event_hash, "hash-preview");
      list.append(row);
    }
    setMessage("The complete application audit chain verified successfully.");
  } catch (error) {
    setMessage(error.message, true);
  }
}

function signOut(callApi = true) {
  if (callApi && state.token) {
    api("/auth/logout", { method: "POST" }).catch(() => {});
  }
  state.token = null;
  state.user = null;
  state.selectedCase = null;
  state.selectedEvidence = null;
  sessionStorage.removeItem("cipher.access_token");
  showWorkspace(false);
  byId("account-area").hidden = true;
  byId("metric-cases").textContent = "0";
  byId("metric-evidence").textContent = "0";
  setMessage("");
  setLoginError("");
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  setLoginError("");
  const payload = {
    email: formValue(form, "email"),
    password: formValue(form, "password"),
  };
  try {
    const result = await fetch(API + "/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await result.json();
    if (!result.ok) throw new Error(data.detail || "Sign-in failed");
    state.token = data.access_token;
    sessionStorage.setItem("cipher.access_token", state.token);
    await enterWorkspace(data.user);
    form.reset();
  } catch (error) {
    setLoginError(error.message);
  }
});

byId("logout-button").addEventListener("click", () => signOut(true));
byId("case-search").addEventListener("submit", (event) => {
  event.preventDefault();
  loadCases();
});
byId("refresh-cases").addEventListener("click", loadCases);
byId("load-users").addEventListener("click", loadUsers);
byId("load-audit").addEventListener("click", loadAudit);

byId("case-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = {
    reference: formValue(form, "reference"),
    title: formValue(form, "title"),
    incident_type: formValue(form, "incident_type"),
    summary: formValue(form, "summary"),
    priority: formValue(form, "priority"),
  };
  try {
    const created = await api("/cases", { method: "POST", body: JSON.stringify(payload) });
    form.reset();
    setMessage("Case " + created.reference + " created.");
    await loadCases();
    await selectCase(created);
  } catch (error) {
    setMessage(error.message, true);
  }
});

byId("evidence-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = {
    reference: formValue(form, "reference"),
    description: formValue(form, "description"),
    submitted_by: state.user.display_name,
    initial_custodian: formValue(form, "initial_custodian"),
    acquired_at: new Date(formValue(form, "acquired_at")).toISOString(),
    sha256_digest: formValue(form, "sha256_digest"),
    size_bytes: Number(formValue(form, "size_bytes")),
    media_type: formValue(form, "media_type"),
  };
  try {
    const created = await api(
      "/cases/" + encodeURIComponent(state.selectedCase.id) + "/evidence",
      { method: "POST", body: JSON.stringify(payload) }
    );
    form.reset();
    byId("evidence-form").elements.acquired_at.value = new Date().toISOString().slice(0, 16);
    byId("evidence-form").elements.media_type.value = "application/octet-stream";
    setMessage("Evidence metadata " + created.reference + " registered.");
    await loadEvidence();
  } catch (error) {
    setMessage(error.message, true);
  }
});

byId("transfer-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = {
    from_custodian: formValue(form, "from_custodian"),
    to_custodian: formValue(form, "to_custodian"),
    actor: state.user.display_name,
    note: formValue(form, "note"),
  };
  try {
    await api(
      "/evidence/" + encodeURIComponent(state.selectedEvidence.id) + "/custody-transfers",
      { method: "POST", body: JSON.stringify(payload) }
    );
    setMessage("Custody transfer recorded and linked to the audit history.");
    await loadCustodyChain();
  } catch (error) {
    setMessage(error.message, true);
  }
});

byId("user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const payload = {
    email: formValue(form, "email"),
    display_name: formValue(form, "display_name"),
    password: formValue(form, "password"),
    role: formValue(form, "role"),
  };
  try {
    const user = await api("/users", { method: "POST", body: JSON.stringify(payload) });
    form.reset();
    setMessage("Account created for " + user.email + ".");
    await loadUsers();
  } catch (error) {
    setMessage(error.message, true);
  }
});

async function restoreSession() {
  if (!state.token) return;
  try {
    const user = await api("/auth/me");
    await enterWorkspace(user);
  } catch {
    signOut(false);
  }
}

const acquisitionInput = document.querySelector("#evidence-form [name='acquired_at']");
if (acquisitionInput) acquisitionInput.value = new Date().toISOString().slice(0, 16);
restoreSession();
