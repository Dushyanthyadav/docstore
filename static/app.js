"use strict";

let csrfToken = null;
let userScopes = [];

function showBanner(message, kind) {
  const banner = document.getElementById("status-banner");
  banner.textContent = message;
  banner.className = "banner " + kind;
  banner.hidden = false;
}

function clearBanner() {
  const banner = document.getElementById("status-banner");
  banner.hidden = true;
  banner.textContent = "";
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KiB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
}

async function loadDocuments() {
  const res = await fetch("/api/documents", { credentials: "same-origin" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Failed to load documents.", "error");
    return;
  }

  const payload = await res.json();
  const docs = payload.documents || [];
  const usedBytes = payload.storage_used_bytes || 0;
  const maxBytes = payload.storage_max_bytes || 500 * 1024 * 1024;

  const meter = document.getElementById("storage-meter");
  if (meter) {
    meter.textContent = formatBytes(usedBytes) + " / " + formatBytes(maxBytes);
  }

  const tbody = document.getElementById("docs-tbody");
  const table = document.getElementById("docs-table");
  const emptyState = document.getElementById("empty-state");

  tbody.replaceChildren();

  if (docs.length === 0) {
    table.hidden = true;
    emptyState.hidden = false;
    return;
  }

  emptyState.hidden = true;
  table.hidden = false;

  const canWrite = userScopes.includes("docs:write");

  for (const doc of docs) {
    const tr = document.createElement("tr");

    // SECURITY: Every dynamic field uses `textContent` — never `innerHTML` —
    // making DOM-based XSS impossible even for strange filenames!
    const nameTd = document.createElement("td");
    nameTd.textContent = doc.original_filename;

    const typeTd = document.createElement("td");
    const typeCode = document.createElement("code");
    typeCode.textContent = doc.content_type.split(";")[0];
    typeTd.appendChild(typeCode);

    const sizeTd = document.createElement("td");
    sizeTd.textContent = formatBytes(doc.size_bytes);

    const hashTd = document.createElement("td");
    const hashCode = document.createElement("code");
    hashCode.textContent = doc.sha256_hex.slice(0, 12) + "…";
    hashCode.title = "SHA-256: " + doc.sha256_hex;
    hashTd.appendChild(hashCode);

    const dateTd = document.createElement("td");
    dateTd.textContent = new Date(doc.created_at).toLocaleString();

    const actionsTd = document.createElement("td");
    const actionsDiv = document.createElement("div");
    actionsDiv.className = "row-actions";

    const downloadLink = document.createElement("a");
    downloadLink.className = "btn small";
    downloadLink.href = "/api/documents/" + encodeURIComponent(doc.id) + "/download";
    downloadLink.textContent = "Download";
    actionsDiv.appendChild(downloadLink);

    if (canWrite) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn small danger";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteDocument(doc.id, doc.original_filename));
      actionsDiv.appendChild(delBtn);
    }

    actionsTd.appendChild(actionsDiv);
    tr.append(nameTd, typeTd, sizeTd, hashTd, dateTd, actionsTd);
    tbody.appendChild(tr);
  }
}

async function uploadDocument(event) {
  event.preventDefault();
  clearBanner();

  const fileInput = document.getElementById("file-input");
  const uploadBtn = document.getElementById("upload-btn");
  if (!fileInput.files || fileInput.files.length === 0) {
    showBanner("Please choose a file first.", "error");
    return;
  }

  const formData = new FormData();
  formData.append("file", fileInput.files[0]);

  uploadBtn.disabled = true;
  uploadBtn.textContent = "Uploading…";

  try {
    const res = await fetch("/api/documents", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrfToken },
      body: formData,
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      showBanner(err.error || "Upload failed.", "error");
      return;
    }

    const created = await res.json();
    fileInput.value = "";
    showBanner("Uploaded \"" + created.original_filename + "\" safely.", "success");
    await loadDocuments();
  } catch (_) {
    showBanner("Network error during upload.", "error");
  } finally {
    uploadBtn.disabled = false;
    uploadBtn.textContent = "Upload";
  }
}

async function deleteDocument(docId, filename) {
  if (!window.confirm("Permanently delete \"" + filename + "\"?")) {
    return;
  }
  clearBanner();

  const res = await fetch("/api/documents/" + encodeURIComponent(docId), {
    method: "DELETE",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": csrfToken },
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Delete failed.", "error");
    return;
  }

  showBanner("Deleted \"" + filename + "\".", "success");
  await loadDocuments();
}

async function signOut() {
  const res = await fetch("/auth/logout", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": csrfToken },
  });
  if (res.ok) {
    const body = await res.json();
    window.location.href = body.logout_url;
  } else {
    showBanner("Failed to sign out.", "error");
  }
}

async function init() {
  const res = await fetch("/api/me", { credentials: "same-origin" });
  const data = await res.json();

  if (!data.authenticated) {
    document.getElementById("logged-out").hidden = false;
    return;
  }

  csrfToken = data.csrf_token;
  userScopes = data.user.scopes || [];

  document.getElementById("user-name").textContent = data.user.username || data.user.id;
  document.getElementById("user-scopes").textContent = userScopes.join(" ") || "none";
  document.getElementById("user-bar").hidden = false;
  document.getElementById("logged-in").hidden = false;

  if (!userScopes.includes("docs:write")) {
    document.getElementById("upload-btn").disabled = true;
    document.getElementById("file-input").disabled = true;
  }

  document.getElementById("upload-form").addEventListener("submit", uploadDocument);
  document.getElementById("refresh-btn").addEventListener("click", loadDocuments);
  document.getElementById("logout-btn").addEventListener("click", signOut);

  await loadDocuments();
}

init();
