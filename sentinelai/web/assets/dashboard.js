const STATUS_LABELS = {
  pass: "Pass",
  mismatch: "Mismatch",
  inconclusive: "Inconclusive",
};

const FIELD_LABELS = {
  snort_result: "Snort Inline Result",
  connection_result: "FTD connection",
};

const RECORD_LABELS = {
  intrusion: "Intrusion event",
  connection_start: "Connection start",
  connection_end: "Connection end",
};

const MAX_FILE_BYTES = 1024 * 1024;
const staticMode = document.body.dataset.mode === "static";
const sampleButton = document.getElementById("run-sample");
const customButton = document.getElementById("run-custom");
const runMessage = document.getElementById("run-message");
const caseList = document.getElementById("case-list");
const copyStatus = document.getElementById("copy-status");
const handoffText = document.getElementById("handoff-text");
let selectedHandoff = "";
let localReview = null;

function element(tag, className, text) {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function label(value) {
  return value.replaceAll("_", " ").replace(/^./, first => first.toUpperCase());
}

function caseName(id) {
  return id.split("-").map(word => label(word)).join(" ");
}

function statusPill(status) {
  const pill = element("span", "status-pill", STATUS_LABELS[status]);
  pill.dataset.status = status;
  return pill;
}

function renderEvidence(references, sourceRecords) {
  const list = document.getElementById("evidence");
  list.replaceChildren();
  const openers = new Map();

  for (const reference of references) {
    const source = sourceRecords.get(reference.id);
    const record = source === undefined ? null : JSON.parse(source);
    const details = element("details", "evidence-record");
    const summary = element("summary", "record-summary");
    const icon = element("span", "record-icon", reference.id);
    const info = element("span", "record-main");
    const title = RECORD_LABELS[record?.event_type] ?? "Source record";
    const result = record?.inline_result ?? record?.action;
    info.append(element("span", "record-title", result ? `${title} · ${result}` : title));
    const metadata = record?.timestamp ? `${reference.location} · ${record.timestamp}` : reference.location;
    info.append(element("span", "record-meta", metadata));
    summary.append(icon, info);
    const body = element("pre", "raw-record", source ?? "Source text unavailable.");
    body.tabIndex = 0;
    details.append(summary, body);
    list.append(details);
    openers.set(reference.id, () => {
      details.open = true;
      summary.focus();
    });
  }

  if (references.length === 0) {
    list.append(element("p", "empty-state", "No source records matched this check."));
  }
  return openers;
}

function renderComparisons(caseResult, openers) {
  const panel = document.getElementById("observations");
  panel.replaceChildren();

  for (const comparison of caseResult.policy_check?.comparisons ?? []) {
    const card = element("section", "comparison-card");
    const header = element("div", "comparison-head");
    header.append(element("h3", "", FIELD_LABELS[comparison.field]), statusPill(comparison.status));
    const values = element("dl", "comparison-values");
    for (const [title, value] of [["Expected", comparison.expected], ["Observed", comparison.observed]]) {
      const pair = element("div", "comparison-value");
      pair.append(element("dt", "comparison-label", title), element("dd", "value-text", label(value)));
      values.append(pair);
    }
    card.append(header, values);
    for (const evidenceId of comparison.evidence_ids) {
      const openEvidence = openers.get(evidenceId);
      if (openEvidence === undefined) continue;
      const link = element("button", "evidence-link", `View ${evidenceId}`);
      link.type = "button";
      link.addEventListener("click", openEvidence);
      card.append(link);
    }
    panel.append(card);
  }

  if (caseResult.policy_check === null) {
    const reason = caseResult.reason === "no_intrusion"
      ? "No intrusion matched the device and signature in the test window."
      : "More than one intrusion matched the device and signature in the test window.";
    panel.append(element("p", "empty-state", reason));
  }
}

function renderCase(caseResult, sourceRecords) {
  document.getElementById("case-name").textContent = caseName(caseResult.case_id);
  document.getElementById("case-status").replaceChildren(statusPill(caseResult.status));
  const openers = renderEvidence(caseResult.evidence, sourceRecords);
  renderComparisons(caseResult, openers);

  document.getElementById("next-check").hidden = caseResult.status === "pass";
  document.getElementById("next-check-text").textContent = caseResult.next_check;
  copyStatus.hidden = true;
  handoffText.hidden = true;

  const handoff = [`${caseName(caseResult.case_id)} — ${STATUS_LABELS[caseResult.status]}`];
  for (const comparison of caseResult.policy_check?.comparisons ?? []) {
    const ids = comparison.evidence_ids.join(", ");
    const citation = ids ? ` [${ids}]` : "";
    handoff.push(`${FIELD_LABELS[comparison.field]}: expected ${label(comparison.expected)}, observed ${label(comparison.observed)}${citation}`);
  }
  for (const reference of caseResult.evidence) {
    handoff.push(`${reference.id}: ${reference.location}`);
  }
  if (caseResult.status !== "pass") handoff.push(`Next check: ${caseResult.next_check}`);
  selectedHandoff = handoff.join("\n");
}

function renderReport(report, sources, sourceName) {
  const sourceRecords = new Map(Object.entries(sources));
  const reviewSource = localReview === null ? null : {
    text: JSON.stringify(report, null, 2) + "\n",
    filename: `${report.checklist_id}-report.json`,
  };
  document.getElementById("checklist-name").textContent = caseName(report.checklist_id);
  document.getElementById("source-name").textContent = sourceName;
  const dateFormat = new Intl.DateTimeFormat("en-GB", {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "UTC",
  });
  document.getElementById("test-window").textContent = dateFormat.formatRange(new Date(report.window.start), new Date(report.window.end));
  document.getElementById("run-context").hidden = false;

  for (const status of Object.keys(STATUS_LABELS)) {
    document.getElementById(`${status}-count`).textContent = report.cases.filter(row => row.status === status).length;
  }
  document.getElementById("run-summary").hidden = false;

  caseList.replaceChildren();
  const buttons = new Map();
  for (const row of report.cases) {
    const button = element("button", "case-button");
    button.type = "button";
    button.setAttribute("aria-pressed", "false");
    const name = element("span", "case-title", caseName(row.case_id));
    const count = row.evidence.length;
    const description = element("span", "case-description", `${count} source record${count === 1 ? "" : "s"}`);
    button.append(name, statusPill(row.status), description);
    button.addEventListener("click", () => {
      for (const choice of buttons.values()) choice.setAttribute("aria-pressed", String(choice === button));
      renderCase(row, sourceRecords);
      localReview?.select(reviewSource, row);
    });
    buttons.set(row.case_id, button);
    const item = document.createElement("li");
    item.append(button);
    caseList.append(item);
  }

  const selected = report.cases.find(row => row.status === "mismatch") ?? report.cases[0];
  buttons.get(selected.case_id).click();
  document.getElementById("workspace").hidden = false;
}

async function loadSample() {
  const response = await fetch("/v1/samples/branch-rollout");
  if (!response.ok) throw new Error("The bundled checklist could not be loaded. Please try again.");
  return response.json();
}

async function loadStaticSample() {
  const response = await fetch("./sample-report.json", {
    mode: "same-origin", redirect: "error", credentials: "omit",
  });
  if (!response.ok) throw new Error("The synthetic report is unavailable.");
  return response.json();
}

async function readFile(file, description) {
  if (file.size > MAX_FILE_BYTES) throw new Error(`${description} exceeds the 1 MiB limit.`);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
  } catch {
    throw new Error(`${description} must be a readable UTF-8 file.`);
  }
}

async function postJSON(path, payload, failureMessage, signal) {
  const response = await fetch(path, {
    method: "POST",
    mode: "same-origin",
    redirect: "error",
    signal,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(typeof error?.detail === "string" ? error.detail : failureMessage);
  }
  return response;
}

async function runChecklist(payload) {
  const response = await postJSON(
    "/v1/checklist-runs?include_evidence=true", payload, "The checklist run did not complete. Please try again.",
  );
  return response.json();
}

function clearResults() {
  localReview?.select(null);
  for (const id of ["run-context", "run-summary", "workspace"]) {
    document.getElementById(id).hidden = true;
  }
  for (const id of ["case-list", "observations", "evidence", "source-name", "handoff-text"]) {
    document.getElementById(id).replaceChildren();
  }
  selectedHandoff = "";
}

async function executeRun(button, sourceName, loadReport) {
  if (sampleButton.disabled) return;
  const buttonLabel = button.textContent;
  sampleButton.disabled = true;
  if (customButton) customButton.disabled = true;
  button.textContent = staticMode ? "Loading…" : "Running…";
  clearResults();
  delete runMessage.dataset.kind;
  runMessage.textContent = staticMode ? "Loading the synthetic report…" : "Checking the FTD export…";
  runMessage.hidden = false;

  try {
    const data = await loadReport();
    renderReport(data.report, data.source_records, sourceName);
    runMessage.hidden = true;
    if (button === customButton) document.getElementById("case-name").focus();
  } catch (error) {
    runMessage.dataset.kind = "error";
    if (staticMode) {
      runMessage.textContent = "Could not load the synthetic report. Please try again.";
    } else {
      runMessage.textContent = error instanceof TypeError
        ? "Could not reach SentinelAI. Check that the local server is running."
        : error.message;
    }
  } finally {
    sampleButton.disabled = false;
    if (customButton) customButton.disabled = false;
    button.textContent = buttonLabel;
  }
}

function runSample() {
  const loadReport = staticMode ? loadStaticSample : async () => runChecklist(await loadSample());
  return executeRun(sampleButton, "Synthetic FTD export", loadReport);
}

function initCustomRun() {
  document.getElementById("custom-run-form").addEventListener("submit", event => {
    event.preventDefault();
    const exportFile = document.getElementById("export-file").files[0];
    const checklistFile = document.getElementById("checklist-file").files[0];
    const inputFormat = document.getElementById("export-input-format").value;
    const start = `${document.getElementById("window-start").value}Z`;
    const end = `${document.getElementById("window-end").value}Z`;

    return executeRun(customButton, exportFile.name, async () => {
      if (!(Date.parse(start) < Date.parse(end))) {
        throw new Error("The start time must be earlier than the end time.");
      }
      const exportText = await readFile(exportFile, "The export");
      const checklist = checklistFile
        ? await readFile(checklistFile, "The checklist")
        : (await loadSample()).checklist;
      return runChecklist({ checklist, window: { start, end }, export: exportText, input_format: inputFormat });
    });
  });
}

document.getElementById("copy-handoff").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(selectedHandoff);
    copyStatus.textContent = "Handoff copied.";
  } catch {
    handoffText.textContent = selectedHandoff;
    handoffText.hidden = false;
    handoffText.focus();
    copyStatus.textContent = "Select and copy the handoff text below.";
  }
  copyStatus.hidden = false;
});

function populateSelect(select, placeholder, choices) {
  const empty = element("option", "", placeholder);
  empty.value = "";
  select.replaceChildren(empty);
  for (const [value, title] of choices) {
    const option = element("option", "", title);
    option.value = value;
    select.append(option);
  }
  select.value = "";
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function initReview() {
  const form = document.getElementById("review-form");
  const fields = document.getElementById("review-fields");
  const reviewer = document.getElementById("reviewer");
  const decision = document.getElementById("review-decision");
  const replacementField = document.getElementById("review-replacement-field");
  const replacement = document.getElementById("review-replacement");
  const note = document.getElementById("review-note");
  const passedNextCheck = document.getElementById("review-passed-next-check");
  const message = document.getElementById("review-message");
  const downloadReport = document.getElementById("download-report");
  let selection = null;
  let pending = null;

  function updateDecision() {
    const editing = decision.value === "edit";
    replacementField.hidden = !editing;
    replacement.disabled = !editing;
    replacement.required = editing;
  }

  function showMessage(text, isError = false) {
    message.textContent = text;
    message.dataset.kind = isError ? "error" : "status";
    message.hidden = false;
  }

  function select(source, caseResult) {
    if (selection?.source === source && selection?.caseId === caseResult?.case_id) return;
    pending?.abort();
    pending = null;
    selection = source === null ? null : { source, caseId: caseResult.case_id };
    form.reset();
    fields.disabled = selection === null;
    downloadReport.disabled = selection === null;
    passedNextCheck.hidden = caseResult?.status !== "pass";
    passedNextCheck.textContent = passedNextCheck.hidden ? "" : `Next check: ${caseResult.next_check}`;
    message.textContent = "";
    message.hidden = true;
    updateDecision();
  }

  decision.addEventListener("change", updateDecision);

  downloadReport.addEventListener("click", () => {
    if (selection === null) return;
    const { text, filename } = selection.source;
    downloadBlob(new Blob([text], { type: "application/json" }), filename);
  });

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (selection === null || pending !== null) return;
    const reviewerLabel = reviewer.value.trim();
    const editedCheck = decision.value === "edit" ? replacement.value.trim() : null;
    if (!reviewerLabel) {
      showMessage("Enter a reviewer label.", true);
      reviewer.focus();
      return;
    }
    if (editedCheck === "") {
      showMessage("Enter a replacement next check.", true);
      replacement.focus();
      return;
    }

    const { source, caseId } = selection;
    const request = new AbortController();
    pending = request;
    fields.disabled = true;
    showMessage("Preparing the review…");
    try {
      const response = await postJSON("/v1/reviews", {
        report: source.text, case_id: caseId, reviewer: reviewerLabel,
        decision: decision.value, note: note.value.trim() || null, next_check: editedCheck,
      }, "The review could not be prepared. Please try again.", request.signal);
      const blob = await response.blob();
      if (pending !== request) return;
      downloadBlob(blob, `${caseId}-review.json`);
      showMessage("Review download started.");
    } catch (error) {
      if (pending !== request) return;
      showMessage(error.message, true);
    } finally {
      if (pending === request) {
        pending = null;
        fields.disabled = false;
      }
    }
  });

  return { select };
}

function initChecklistBuilder() {
  const exportInput = document.getElementById("baseline-export");
  const formatInput = document.getElementById("baseline-input-format");
  const findButton = document.getElementById("find-selectors");
  const message = document.getElementById("builder-message");
  const addForm = document.getElementById("add-checklist-case");
  const selectorPicker = document.getElementById("case-selector");
  const snortInput = document.getElementById("draft-snort");
  const connectionInput = document.getElementById("draft-connection");
  const saveForm = document.getElementById("save-checklist");
  const draftList = document.getElementById("draft-cases");
  const downloadButton = document.getElementById("download-checklist");
  let selectors = [];
  const cases = [];

  function showMessage(text, isError = false) {
    message.textContent = text;
    message.dataset.kind = isError ? "error" : "status";
    message.hidden = false;
  }

  function renderDraft() {
    draftList.replaceChildren();
    saveForm.hidden = cases.length === 0;
    for (const row of cases) {
      const item = element("li", "draft-case");
      const content = element("div", "draft-case-copy");
      content.append(
        element("strong", "", row.id),
        element("span", "field-hint", `SID ${row.sid} · ${row.device_uuid}`),
        element("span", "field-hint", [
          row.expected_snort && `Snort ${label(row.expected_snort)}`,
          row.expected_connection && `Connection ${label(row.expected_connection)}`,
        ].filter(Boolean).join(" · ")),
      );
      const remove = element("button", "button button-quiet", "Remove");
      remove.type = "button";
      remove.setAttribute("aria-label", `Remove ${row.id}`);
      remove.addEventListener("click", () => {
        cases.splice(cases.indexOf(row), 1);
        renderDraft();
        showMessage(`Removed ${row.id}.`);
        findButton.focus();
      });
      item.append(content, remove);
      draftList.append(item);
    }
  }

  function clearSelectors() {
    selectors = [];
    addForm.hidden = true;
    message.hidden = true;
  }
  exportInput.addEventListener("change", clearSelectors);
  formatInput.addEventListener("change", clearSelectors);

  findButton.addEventListener("click", async () => {
    const file = exportInput.files[0];
    const inputFormat = file ? formatInput.value : "normalized";
    findButton.disabled = true;
    exportInput.disabled = true;
    formatInput.disabled = true;
    addForm.hidden = true;
    showMessage("Finding device and rule pairs…");
    try {
      const exportText = file ? await readFile(file, "The reference export") : (await loadSample()).export;
      const response = await postJSON(
        "/v1/checklist-selectors", { export: exportText, input_format: inputFormat }, "The reference export could not be checked.",
      );
      const options = await response.json();
      selectors = options.selectors;
      if (selectors.length === 0) {
        showMessage("No intrusion events with a device ID and SID were found.", true);
        return;
      }

      populateSelect(selectorPicker, "Select a device and rule", selectors.map((choice, index) => [
        String(index), [choice.signature, `SID ${choice.sid}`, choice.device_uuid].filter(Boolean).join(" · "),
      ]));
      populateSelect(snortInput, "Skip Snort check", options.expected_snort.map(value => [value, label(value)]));
      populateSelect(connectionInput, "Skip connection check", options.expected_connection.map(value => [value, label(value)]));
      addForm.hidden = false;
      showMessage(`Found ${selectors.length} device and rule pair${selectors.length === 1 ? "" : "s"} in ${file?.name ?? "the bundled export"}.`);
      selectorPicker.focus();
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      findButton.disabled = false;
      exportInput.disabled = false;
      formatInput.disabled = false;
    }
  });

  addForm.addEventListener("submit", event => {
    event.preventDefault();
    const selector = selectors[Number(selectorPicker.value)];
    const id = document.getElementById("draft-case-id").value.trim();
    const expectedSnort = snortInput.value || null;
    const expectedConnection = connectionInput.value || null;
    if (!selectorPicker.value || !selector) {
      showMessage("Choose a device and rule.", true);
      return;
    }
    if (!/^[a-z0-9][a-z0-9_-]{0,79}$/.test(id)) {
      showMessage("Use a case ID with lowercase letters, numbers, underscores, or hyphens.", true);
      return;
    }
    if (expectedSnort === null && expectedConnection === null) {
      showMessage("Choose at least one expected outcome.", true);
      return;
    }
    if (cases.some(row => row.id === id || (row.device_uuid === selector.device_uuid && row.sid === selector.sid))) {
      showMessage("Each case needs a unique ID and device/rule pair.", true);
      return;
    }

    cases.push({
      id, device_uuid: selector.device_uuid, sid: selector.sid,
      expected_snort: expectedSnort, expected_connection: expectedConnection,
    });
    renderDraft();
    addForm.reset();
    showMessage(`Added ${id} to the checklist.`);
    selectorPicker.focus();
  });

  saveForm.addEventListener("submit", async event => {
    event.preventDefault();
    const id = document.getElementById("draft-checklist-id").value.trim();
    downloadButton.disabled = true;
    try {
      const response = await postJSON("/v1/checklists", { id, cases }, "The checklist could not be saved.");
      // Download the server's JSON bytes without parsing numeric identifiers in JavaScript.
      downloadBlob(await response.blob(), `${id}.json`);
      showMessage(`Download started for ${id}.json. Choose it under Run your own check to reuse it.`);
    } catch (error) {
      showMessage(error.message, true);
    } finally {
      downloadButton.disabled = false;
    }
  });
}

if (staticMode) {
  sampleButton.textContent = "Load sample";
} else {
  initCustomRun();
  initChecklistBuilder();
  localReview = initReview();
}
sampleButton.addEventListener("click", runSample);
runSample();
