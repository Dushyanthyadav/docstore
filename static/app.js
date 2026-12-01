"use strict";

const MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024;

let csrfToken = null;
let userScopes = [];
let allDocuments = [];
let pendingDeleteDoc = null;

function showBanner(message, kind) {
  const banner = document.getElementById("status-banner");
  const text = document.getElementById("banner-text");
  text.textContent = message;
  banner.className = "banner " + kind;
  banner.hidden = false;
}

function clearBanner() {
  const banner = document.getElementById("status-banner");
  banner.hidden = true;
  document.getElementById("banner-text").textContent = "";
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KiB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
}

function classifyExtension(filename) {
  const parts = filename.split(".");
  const ext = parts.length > 1 ? parts.pop().toUpperCase().slice(0, 5) : "FILE";
  let category = "";
  if (ext === "PDF") category = "pdf";
  else if (["PNG", "JPG", "JPEG", "WEBP"].includes(ext)) category = "img";
  else if (["ZIP"].includes(ext)) category = "archive";
  return { ext, category };
}

function updateSelectedFilePreview() {
  const fileInput = document.getElementById("file-input");
  const bar = document.getElementById("selected-file-bar");
  const uploadBtn = document.getElementById("upload-btn");

  if (!fileInput.files || fileInput.files.length === 0) {
    bar.hidden = true;
    return;
  }

  const file = fileInput.files[0];
  const { ext, category } = classifyExtension(file.name);

  const extBadge = document.getElementById("selected-ext");
  extBadge.textContent = ext;
  extBadge.className = "ext-badge" + (category ? " " + category : "");

  document.getElementById("selected-name").textContent = file.name;
  document.getElementById("selected-size").textContent = formatBytes(file.size);
  bar.hidden = false;

  if (file.size > MAX_SINGLE_FILE_BYTES) {
    showBanner("Selected file exceeds the 25.00 MiB single-file limit.", "error");
    uploadBtn.disabled = true;
  } else if (file.size === 0) {
    showBanner("Empty (0-byte) files cannot be uploaded.", "error");
    uploadBtn.disabled = true;
  } else {
    clearBanner();
    uploadBtn.disabled = !userScopes.includes("docs:write");
  }
}

function clearSelectedFile() {
  const fileInput = document.getElementById("file-input");
  fileInput.value = "";
  document.getElementById("selected-file-bar").hidden = true;
}

function updateQuotaMetrics(usedBytes, maxBytes, docs) {
  const safeMax = maxBytes > 0 ? maxBytes : 500 * 1024 * 1024;
  const pct = Math.min(100, Math.round((usedBytes / safeMax) * 100));
  const fillWidth = Math.min(200, Math.max(usedBytes > 0 ? 3 : 0, (usedBytes / safeMax) * 200));

  document.getElementById("storage-meter").textContent =
    formatBytes(usedBytes) + " / " + formatBytes(safeMax);

  const pctBadge = document.getElementById("storage-pct");
  pctBadge.textContent = pct + "%";
  pctBadge.className = "kpi-badge" + (pct >= 80 ? " warn" : "");

  // SECURITY: Set SVG `width` attribute (never inline `style="..."`) to keep `style-src 'self'` 100% strict!
  const quotaFill = document.getElementById("quota-fill");
  quotaFill.setAttribute("width", String(fillWidth.toFixed(1)));
  quotaFill.setAttribute(
    "class",
    "quota-fill" + (pct >= 95 ? " danger" : pct >= 80 ? " warn" : "")
  );

  const remaining = Math.max(0, safeMax - usedBytes);
  document.getElementById("storage-remaining").textContent =
    formatBytes(remaining) + " available across instance";

  document.getElementById("doc-count").textContent = String(docs.length);
  const personalBytes = docs.reduce((acc, d) => acc + (d.size_bytes || 0), 0);
  document.getElementById("user-bytes-sub").textContent =
    formatBytes(personalBytes) + " in your personal vault";
}

function renderFilteredDocuments() {
  const query = document.getElementById("search-input").value.trim().toLowerCase();
  const sortMode = document.getElementById("sort-select").value;
  const tbody = document.getElementById("docs-tbody");
  const tableWrap = document.getElementById("table-wrap");
  const emptyState = document.getElementById("empty-state");
  const emptyTitle = document.getElementById("empty-title");
  const emptyDesc = document.getElementById("empty-desc");
  const summary = document.getElementById("vault-filter-summary");

  let filtered = allDocuments.filter((doc) => {
    if (!query) return true;
    return (
      doc.original_filename.toLowerCase().includes(query) ||
      doc.content_type.toLowerCase().includes(query) ||
      doc.sha256_hex.toLowerCase().includes(query)
    );
  });

  filtered.sort((a, b) => {
    if (sortMode === "oldest") return new Date(a.created_at) - new Date(b.created_at);
    if (sortMode === "largest") return b.size_bytes - a.size_bytes;
    if (sortMode === "name") return a.original_filename.localeCompare(b.original_filename);
    return new Date(b.created_at) - new Date(a.created_at);
  });

  if (query) {
    summary.textContent =
      "Showing " + filtered.length + " of " + allDocuments.length + " documents";
  } else {
    summary.textContent =
      allDocuments.length === 1
        ? "1 stored document"
        : allDocuments.length + " stored documents";
  }

  tbody.replaceChildren();

  if (filtered.length === 0) {
    tableWrap.hidden = true;
    emptyState.hidden = false;
    if (allDocuments.length > 0 && query) {
      emptyTitle.textContent = "No matching documents";
      emptyDesc.textContent = "Try clearing or adjusting your search filter.";
    } else {
      emptyTitle.textContent = "Your vault is empty";
      emptyDesc.textContent =
        "Drop a PDF, note, spreadsheet, or archive above to store your first document.";
    }
    return;
  }

  emptyState.hidden = true;
  tableWrap.hidden = false;

  const canWrite = userScopes.includes("docs:write");

  for (const doc of filtered) {
    const tr = document.createElement("tr");

    // 1. Document column (extension badge + filename + detected MIME)
    // SECURITY: Always `textContent`, never `innerHTML`!
    const docTd = document.createElement("td");
    const docCell = document.createElement("div");
    docCell.className = "doc-cell";

    const { ext, category } = classifyExtension(doc.original_filename);
    const badge = document.createElement("span");
    badge.className = "ext-badge" + (category ? " " + category : "");
    badge.textContent = ext;

    const titleStack = document.createElement("div");
    titleStack.className = "doc-title-stack";

    const nameEl = document.createElement("span");
    nameEl.className = "doc-filename";
    nameEl.textContent = doc.original_filename;

    const mimeEl = document.createElement("span");
    mimeEl.className = "doc-mime";
    mimeEl.textContent = doc.content_type.split(";")[0];

    titleStack.append(nameEl, mimeEl);
    docCell.append(badge, titleStack);
    docTd.appendChild(docCell);

    // 2. Size column
    const sizeTd = document.createElement("td");
    sizeTd.className = "tabular";
    sizeTd.textContent = formatBytes(doc.size_bytes);

    // 3. SHA-256 Digest with one-click copy
    const hashTd = document.createElement("td");
    const hashBtn = document.createElement("button");
    hashBtn.type = "button";
    hashBtn.className = "hash-btn";
    hashBtn.title = "Click to copy full SHA-256: " + doc.sha256_hex;
    hashBtn.textContent = doc.sha256_hex.slice(0, 12) + "…";
    hashBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(doc.sha256_hex);
        hashBtn.textContent = "Copied SHA-256";
        hashBtn.classList.add("copied");
        setTimeout(() => {
          hashBtn.textContent = doc.sha256_hex.slice(0, 12) + "…";
          hashBtn.classList.remove("copied");
        }, 1600);
      } catch (_) {
        showBanner("SHA-256: " + doc.sha256_hex, "success");
      }
    });
    hashTd.appendChild(hashBtn);

    // 4. Uploaded timestamp
    const dateTd = document.createElement("td");
    dateTd.className = "tabular";
    dateTd.textContent = new Date(doc.created_at).toLocaleDateString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });

    // 5. Actions column
    const actionsTd = document.createElement("td");
    const actionsDiv = document.createElement("div");
    actionsDiv.className = "row-actions";

    const downloadLink = document.createElement("a");
    downloadLink.className = "btn btn-secondary btn-sm";
    downloadLink.href = "/api/documents/" + encodeURIComponent(doc.id) + "/download";
    downloadLink.textContent = "Download";
    actionsDiv.appendChild(downloadLink);

    if (canWrite) {
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => promptDeleteDocument(doc));
      actionsDiv.appendChild(delBtn);
    }

    actionsTd.appendChild(actionsDiv);
    tr.append(docTd, sizeTd, hashTd, dateTd, actionsTd);
    tbody.appendChild(tr);
  }
}

async function loadDocuments() {
  const res = await fetch("/api/documents", { credentials: "same-origin" });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Failed to load documents.", "error");
    return;
  }

  const payload = await res.json();
  allDocuments = payload.documents || [];
  const usedBytes = payload.storage_used_bytes || 0;
  const maxBytes = payload.storage_max_bytes || 500 * 1024 * 1024;

  updateQuotaMetrics(usedBytes, maxBytes, allDocuments);
  renderFilteredDocuments();
}

async function uploadDocument(event) {
  event.preventDefault();
  clearBanner();

  const fileInput = document.getElementById("file-input");
  const uploadBtn = document.getElementById("upload-btn");
  if (!fileInput.files || fileInput.files.length === 0) {
    showBanner("Please select or drop a file first.", "error");
    return;
  }

  const formData = new FormData();
  formData.append("file", fileInput.files[0]);

  uploadBtn.disabled = true;
  uploadBtn.textContent = "Encrypting & uploading…";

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
    clearSelectedFile();
    showBanner(
      "Stored \"" +
        created.original_filename +
        "\" (" +
        formatBytes(created.size_bytes) +
        ") with SHA-256 verification.",
      "success"
    );
    await loadDocuments();
  } catch (_) {
    showBanner("Network error during upload.", "error");
  } finally {
    uploadBtn.disabled = false;
    uploadBtn.textContent = "Upload to Vault";
  }
}

function promptDeleteDocument(doc) {
  pendingDeleteDoc = doc;
  document.getElementById("modal-doc-name").textContent = doc.original_filename;
  const dialog = document.getElementById("delete-dialog");
  if (typeof dialog.showModal === "function") {
    dialog.showModal();
  } else if (window.confirm("Permanently delete \"" + doc.original_filename + "\"?")) {
    confirmDeleteDocument();
  }
}

async function confirmDeleteDocument() {
  if (!pendingDeleteDoc) return;
  const doc = pendingDeleteDoc;
  pendingDeleteDoc = null;

  const dialog = document.getElementById("delete-dialog");
  if (dialog.open) dialog.close();

  clearBanner();

  const res = await fetch("/api/documents/" + encodeURIComponent(doc.id), {
    method: "DELETE",
    credentials: "same-origin",
    headers: { "X-CSRF-Token": csrfToken },
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    showBanner(err.error || "Delete failed.", "error");
    return;
  }

  showBanner("Permanently erased \"" + doc.original_filename + "\".", "success");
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

function setupDragAndDrop() {
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");

  if (!userScopes.includes("docs:write")) {
    dropzone.classList.add("is-disabled");
    fileInput.disabled = true;
    document.getElementById("dropzone-title").textContent =
      "Read-only account (missing docs:write scope)";
    return;
  }

  fileInput.addEventListener("change", updateSelectedFilePreview);
  document.getElementById("clear-file-btn").addEventListener("click", clearSelectedFile);

  ["dragenter", "dragover"].forEach((evtName) => {
    dropzone.addEventListener(evtName, (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
  });

  ["dragleave", "drop"].forEach((evtName) => {
    dropzone.addEventListener(evtName, (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      fileInput.files = e.dataTransfer.files;
      updateSelectedFilePreview();
    }
  });
}

async function init() {
  document.getElementById("banner-close").addEventListener("click", clearBanner);

  const bootLoader = document.getElementById("boot-loader");
  try {
    const res = await fetch("/api/me", { credentials: "same-origin" });
    const data = await res.json();
    bootLoader.hidden = true;

    if (!data.authenticated) {
      document.getElementById("nav-guest").hidden = false;
      document.getElementById("logged-out").hidden = false;
      return;
    }

    csrfToken = data.csrf_token;
    userScopes = data.user.scopes || [];

    const displayName = data.user.username || data.user.id;
    document.getElementById("user-name").textContent = displayName;
    document.getElementById("user-avatar").textContent = displayName
      .charAt(0)
      .toUpperCase();
    document.getElementById("user-sub-short").textContent =
      "sub:" + String(data.user.id).slice(0, 10) + "…";

    const scopeGroup = document.getElementById("scope-pills");
    scopeGroup.replaceChildren();
    for (const s of userScopes) {
      const pill = document.createElement("span");
      pill.className = "scope-pill";
      pill.textContent = s;
      scopeGroup.appendChild(pill);
    }

    document.getElementById("user-bar").hidden = false;
    document.getElementById("logged-in").hidden = false;

    setupDragAndDrop();

    document.getElementById("upload-form").addEventListener("submit", uploadDocument);
    document.getElementById("refresh-btn").addEventListener("click", loadDocuments);
    document.getElementById("logout-btn").addEventListener("click", signOut);
    document.getElementById("search-input").addEventListener("input", renderFilteredDocuments);
    document.getElementById("sort-select").addEventListener("change", renderFilteredDocuments);

    const dialog = document.getElementById("delete-dialog");
    document.getElementById("modal-cancel").addEventListener("click", () => {
      pendingDeleteDoc = null;
      dialog.close();
    });
    document.getElementById("modal-confirm").addEventListener("click", confirmDeleteDocument);

    await loadDocuments();
  } catch (_) {
    bootLoader.hidden = true;
    showBanner("Unable to reach server. Please refresh the page.", "error");
  }
}

init();
