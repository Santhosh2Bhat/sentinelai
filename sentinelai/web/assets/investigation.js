"use strict";

const REPLAY_LIMIT_BYTES = 4 * 1024 * 1024;
const OBSERVATION_LABELS = new Map([
  ["preloaded_event", "Recorded intrusion event"],
  ["read_policy_snapshot", "Read policy snapshot"],
  ["read_deployment_history", "Read deployment history"],
  ["search_guidance", "Search release guidance"],
]);
const OBSERVATION_DESCRIPTIONS = new Map([
  ["preloaded_event", "The investigation starts with this scoped event from the synthetic export."],
  ["read_policy_snapshot", "The recorded tool returned this policy revision and its validity window."],
  ["read_deployment_history", "The recorded tool returned the deployment revisions and their effective times."],
  ["search_guidance", "The recorded search returned these release-specific passages from Cisco documentation."],
]);
const OUTCOME_LABELS = new Map([
  ["detection_mode_consistent", "Detection mode is consistent with the event"],
  ["event_policy_conflict", "The event conflicts with the event-time policy"],
  ["deployment_changed_after_event", "The deployment changed after the event"],
  ["insufficient_evidence", "More evidence is needed"],
  ["conflicting_evidence", "The exports contain conflicting evidence"],
]);
const REASON_LABELS = new Map([
  ["invalid_tool_call", "Invalid model tool response"],
  ["invalid_handoff", "Handoff failed evidence checks"],
  ["repeated_tool_call", "Repeated tool request"],
  ["model_call_budget", "Model request limit reached"],
  ["read_budget", "Evidence read limit reached"],
  ["model_unavailable", "Model unavailable"],
  ["verified_handoff", "Evidence checks passed"],
  ["validated", "Evidence checks passed"],
]);
const replayState = { bundle: null, selected: 0, stage: 0, stages: [], recordingHash: null };

function byId(id) { return document.getElementById(id); }

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function object(value) { return value !== null && typeof value === "object" && !Array.isArray(value); }
function number(value) { return typeof value === "number" && Number.isFinite(value) && value >= 0; }
function text(value, fallback = "Not recorded") {
  return typeof value === "string" || typeof value === "number" ? String(value) : fallback;
}
function humanize(value) {
  const words = text(value, "Unknown").replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}
function reasonLabel(result) { return REASON_LABELS.get(result.reason) ?? "Investigation stopped"; }
function completionLabel(result) { return result.mode === "fallback" ? "Safe stop · no AI finding accepted" : "Completed · evidence checks passed"; }
function requireText(value, max = 512) {
  if (typeof value !== "string" || !value.length || value.length > max) throw new Error("Invalid recording text");
}
function requireRefs(value) {
  if (!Array.isArray(value) || value.length > 32) throw new Error("Invalid recording references");
  value.forEach(item => requireText(item, 128));
}

function validateResult(result) {
  if (!object(result) || !OUTCOME_LABELS.has(result.outcome) || !["adaptive", "fixed", "fallback"].includes(result.mode)) throw new Error("Invalid recorded result");
  requireText(result.next_check, 2048);
  requireText(result.model);
  requireText(result.run_id, 128);
  requireText(result.reason, 128);
  for (const key of ["event_ids", "artifact_ids", "guidance_ids"]) requireRefs(result[key]);
  if (!Array.isArray(result.observations) || result.observations.length > 20 || !Array.isArray(result.steps) || result.steps.length > 100) throw new Error("Invalid recorded steps");
  for (const observation of result.observations) {
    if (!object(observation) || !OBSERVATION_LABELS.has(observation.name) || !["ok", "unavailable"].includes(observation.status) || !object(observation.data)) throw new Error("Invalid observation");
    requireText(observation.id, 128);
    requireRefs(observation.refs);
  }
  for (const step of result.steps) {
    requireText(step.name, 128);
    if (!["ok", "failed"].includes(step.status) || !number(step.elapsed_ms)) throw new Error("Invalid step timing");
    if (step.usage != null && (!object(step.usage) || !number(step.usage.input_tokens) || !number(step.usage.output_tokens))) throw new Error("Invalid step usage");
    if (step.proposed_read_count !== undefined && (step.name !== "model_call" || step.status !== "ok" || !Number.isInteger(step.proposed_read_count) || step.proposed_read_count < 2 || step.proposed_read_count > 4)) throw new Error("Invalid proposed-read count");
  }
  if (!object(result.usage)) throw new Error("Missing usage");
  for (const key of ["model_calls", "calls_with_usage", "input_tokens", "output_tokens"]) {
    if (!Number.isSafeInteger(result.usage[key]) || result.usage[key] < 0) throw new Error("Invalid usage");
  }
  if (result.usage.calls_with_usage > result.usage.model_calls) throw new Error("Invalid usage coverage");
}

function validateBundle(bundle) {
  if (!object(bundle) || bundle.schema_version !== "1" || bundle.provenance !== "synthetic" || !["bedrock", "scripted"].includes(bundle.recording_kind)) throw new Error("Unsupported recording");
  requireText(bundle.recorded_at_utc, 128);
  requireText(bundle.source_commit, 128);
  if (!Array.isArray(bundle.cases) || bundle.cases.length < 1 || bundle.cases.length > 100) throw new Error("Missing recorded cases");
  const ids = new Set();
  for (const scenario of bundle.cases) {
    requireText(scenario.id, 128);
    requireText(scenario.title, 256);
    requireText(scenario.question, 2048);
    if (ids.has(scenario.id)) throw new Error("Duplicate case");
    ids.add(scenario.id);
    validateResult(scenario.result);
    if (scenario.fixed != null) validateResult(scenario.fixed);
  }
  return bundle;
}

function safeGuidanceURL(value) {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    const cisco = url.hostname === "cisco.com" || url.hostname.endsWith(".cisco.com");
    return url.protocol === "https:" && cisco && !url.username && !url.password && (!url.port || url.port === "443") ? url.href : null;
  } catch { return null; }
}

function buildStages(result) {
  let cursor = -1;
  const stages = result.observations.map((observation, index) => {
    let step = null;
    let modelStep = null;
    if (observation.name !== "preloaded_event") {
      const match = result.steps.findIndex((candidate, position) => position > cursor && candidate.name === observation.name);
      if (match >= 0) {
        for (let position = cursor + 1; position < match; position += 1) {
          if (result.steps[position].name === "model_call") modelStep = result.steps[position];
        }
        cursor = match;
        step = result.steps[match];
      }
    }
    return { observation, index, step, modelStep, final: false, title: OBSERVATION_LABELS.get(observation.name) };
  });
  stages.push({ final: true, title: result.mode === "fallback" ? "Safe stop" : "Validated handoff", index: result.observations.length });
  return stages;
}

function duration(value) { return `${Math.round(value).toLocaleString("en-US")} ms`; }
function totalDuration(result) { return result.steps.reduce((total, step) => total + step.elapsed_ms, 0); }
function tokenTotal(result) {
  const usage = result.usage;
  if (usage.model_calls > 0 && usage.calls_with_usage === 0) return "Unknown";
  const suffix = usage.calls_with_usage < usage.model_calls ? "+" : "";
  return `${(usage.input_tokens + usage.output_tokens).toLocaleString("en-US")}${suffix}`;
}

function addFact(list, label, value) {
  const pair = node("div", "fact");
  pair.append(node("dt", "", label), node("dd", "", text(value)));
  list.append(pair);
}

function observationFacts(observation) {
  const data = observation.data;
  const facts = node("dl", "facts");
  const fields = new Map([
    ["preloaded_event", [["record_id", "Event reference"], ["event_type", "Event type"], ["timestamp", "Event time"], ["inline_result", "Snort result"]]],
    ["read_policy_snapshot", [["id", "Policy reference"], ["revision", "Revision"], ["inspection_mode", "Inspection mode"], ["rule_action", "Rule action"], ["valid_from", "Valid from"], ["valid_until", "Valid until"], ["captured_at", "Captured at"]]],
    ["read_deployment_history", [["id", "Deployment reference"]]],
    ["search_guidance", [["release", "FTD release"]]],
  ]);
  for (const [key, label] of fields.get(observation.name) ?? []) {
    if (Object.hasOwn(data, key)) addFact(facts, label, data[key] === null ? "No end recorded" : data[key]);
  }
  return facts;
}

function dataTable(headers, rows) {
  const table = node("table", "");
  const head = node("thead", "");
  const header = node("tr", "");
  for (const title of headers) {
    const cell = node("th", "", title);
    cell.scope = "col";
    header.append(cell);
  }
  head.append(header);
  const body = node("tbody", "");
  for (const row of rows) {
    const line = node("tr", "");
    row.forEach(value => line.append(node("td", "", text(value, "—"))));
    body.append(line);
  }
  table.append(head, body);
  return table;
}

function renderGuidance(data) {
  const wrapper = node("div", "guidance-passages");
  for (const passage of (Array.isArray(data.guidance) ? data.guidance : []).slice(0, 10)) {
    if (!object(passage)) continue;
    const section = node("section", "guidance-passage");
    section.append(node("h3", "", text(passage.title, "Recorded guidance")), node("p", "", text(passage.text)));
    const href = safeGuidanceURL(passage.source_url);
    if (href !== null) {
      const link = node("a", "guidance-link", `${text(passage.source_section, "Cisco documentation")} ↗`);
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      section.append(link);
    }
    wrapper.append(section);
  }
  return wrapper;
}

function revealSource(index) {
  if (index > replayState.stage) {
    replayState.stage = index;
    renderStage();
  }
  const card = byId(`observation-source-${index}`);
  if (card) {
    card.open = true;
    card.querySelector("summary").focus();
    card.scrollIntoView({ behavior: "auto", block: "nearest" });
  }
}

function citationButtons(references, result) {
  const wrapper = node("div", "citation-list");
  for (const reference of references) {
    const source = result.observations.findIndex(observation => observation.refs.includes(reference));
    if (source >= 0) {
      const button = node("button", "citation", reference);
      button.type = "button";
      button.setAttribute("aria-label", `Inspect source ${reference}`);
      button.addEventListener("click", () => revealSource(source));
      wrapper.append(button);
    } else {
      wrapper.append(node("span", "citation", reference));
    }
  }
  return wrapper;
}

function renderSources(result, visibleCount) {
  const sources = byId("observation-sources");
  sources.replaceChildren();
  const visible = result.observations.slice(0, visibleCount);
  byId("source-count").textContent = `${visible.length} recorded ${visible.length === 1 ? "observation" : "observations"}`;
  visible.forEach((observation, index) => {
    const card = node("details", "source-card");
    card.id = `observation-source-${index}`;
    const summary = node("summary", "");
    const info = node("span", "source-info");
    info.append(node("span", "source-title", OBSERVATION_LABELS.get(observation.name)), node("span", "source-meta", `${observation.id} · ${observation.refs.join(", ") || "No source returned"} · ${observation.status}`));
    summary.append(info);
    const body = node("div", "source-body");
    body.append(node("p", "", observation.status === "ok" ? "Exact structured observation returned to the investigation." : "The requested evidence was unavailable. No source content was returned."));
    if (observation.name === "search_guidance") body.append(renderGuidance(observation.data));
    const raw = node("pre", "raw-data", JSON.stringify(observation.data, null, 2));
    raw.tabIndex = 0;
    raw.setAttribute("aria-label", "Recorded source data");
    body.append(raw);
    card.append(summary, body);
    sources.append(card);
  });
  if (!visible.length) sources.append(node("p", "small-copy", "No source observation was recorded for this run."));
}

function renderFinal(result, container) {
  const fallback = result.mode === "fallback";
  const outcome = node("div", "outcome-box");
  outcome.append(node("p", "outcome-label", fallback ? "Safe stop: no AI finding accepted" : OUTCOME_LABELS.get(result.outcome)));
  if (fallback) outcome.append(node("p", "small-copy", `Recorded outcome: ${OUTCOME_LABELS.get(result.outcome)}.`));
  const check = node("div", "next-check");
  check.append(node("h3", "", fallback ? "Next evidence check" : "Approved next check"), node("p", "", result.next_check), node("p", "small-copy", fallback ? "Application-provided evidence collection guidance. A person still decides whether to act." : "Application-validated recommendation. A person still decides whether to act."));
  outcome.append(check);
  const reason = fallback ? `Stop reason: ${reasonLabel(result)}. No AI finding was accepted.` : `${humanize(result.mode)} result · ${reasonLabel(result)}. This is not a confirmed root cause.`;
  container.append(outcome, citationButtons([...result.event_ids, ...result.artifact_ids, ...result.guidance_ids], result), node("p", "outcome-reason", reason));
}

function renderObservation(stage, result, container) {
  const observation = stage.observation;
  if (observation.status !== "ok") {
    container.append(node("p", "", "Evidence was unavailable for this request. The investigation must continue with the sources it actually received."));
  } else {
    container.append(observationFacts(observation));
    if (observation.name === "read_deployment_history" && Array.isArray(observation.data.entries)) {
      const scroll = node("div", "table-scroll");
      scroll.append(dataTable(["Effective from", "Policy revision"], observation.data.entries.slice(0, 256).filter(object).map(entry => [entry.effective_from, entry.revision])));
      container.append(scroll);
    }
    if (observation.name === "search_guidance") container.append(renderGuidance(observation.data));
  }
  container.append(citationButtons(observation.refs, result));
  if (stage.step) container.append(node("p", "outcome-reason", `Recorded tool duration: ${duration(stage.step.elapsed_ms)}.`));
  if (stage.modelStep) container.append(node("p", "small-copy", `Preceding model request: ${duration(stage.modelStep.elapsed_ms)}. ${stage.modelStep.usage ? `${stage.modelStep.usage.input_tokens} input / ${stage.modelStep.usage.output_tokens} output tokens recorded.` : "Provider token usage unknown for this request."}`));
  if (stage.modelStep?.proposed_read_count) container.append(node("p", "small-copy", `The model proposed ${stage.modelStep.proposed_read_count} reads. The executor validated the batch and selected its first read. Other proposed reads were not executed; the next decision uses the returned evidence.`));
}

function renderTimeline() {
  const list = byId("tool-timeline");
  list.replaceChildren();
  replayState.stages.forEach((stage, index) => {
    const item = node("li", "");
    const button = node("button", "timeline-button");
    button.type = "button";
    if (index === replayState.stage) button.setAttribute("aria-current", "step");
    const copy = node("span", "timeline-copy");
    let subtitle = replayState.bundle.cases[replayState.selected].result.mode === "fallback" ? "No AI finding accepted" : "Validated output";
    if (!stage.final) subtitle = stage.step ? `${humanize(stage.observation.status)} · ${duration(stage.step.elapsed_ms)}` : "Preloaded context";
    copy.append(node("span", "timeline-title", stage.title), node("span", "timeline-subtitle", subtitle));
    button.append(node("span", "timeline-number", String(index + 1).padStart(2, "0")), copy);
    button.addEventListener("click", () => navigateTo(index));
    item.append(button);
    list.append(item);
  });
}

function renderStage() {
  const result = replayState.bundle.cases[replayState.selected].result;
  const stage = replayState.stages[replayState.stage];
  const final = stage.final;
  byId("stage-label").textContent = `Step ${replayState.stage + 1} of ${replayState.stages.length}`;
  byId("stage-count").textContent = `${replayState.stages.length} steps`;
  byId("replay-heading").textContent = stage.title;
  byId("stage-description").textContent = final ? (result.mode === "fallback" ? "The recorded run stopped safely without accepting an AI finding. The next check is application-provided evidence collection guidance." : "The application checked this bounded conclusion against the sources observed in the recorded run.") : OBSERVATION_DESCRIPTIONS.get(stage.observation.name);
  const status = final ? (result.mode === "fallback" ? "fallback" : "validated") : stage.observation.status;
  byId("stage-status").textContent = status === "fallback" ? "Safe stop" : humanize(status);
  byId("stage-status").dataset.status = status;
  const content = byId("stage-content");
  content.replaceChildren();
  if (final) renderFinal(result, content);
  else renderObservation(stage, result, content);
  renderTimeline();
  renderSources(result, final ? result.observations.length : replayState.stage + 1);
  byId("previous-stage").disabled = replayState.stage === 0;
  byId("restart-replay").disabled = replayState.stage === 0;
  byId("next-stage").disabled = final;
  byId("next-stage").textContent = replayState.stage === replayState.stages.length - 2 ? (result.mode === "fallback" ? "View safe stop →" : "View handoff →") : "Next step →";
  byId("stage-announcement").textContent = `Step ${replayState.stage + 1} of ${replayState.stages.length}: ${stage.title}`;
  byId("review-fields").disabled = !final || replayState.recordingHash === null;
  byId("review-status").textContent = !final ? "Review is available at the final step." : replayState.recordingHash === null ? "A recording fingerprint is required for attributable feedback. Open this page over HTTPS or localhost in a browser with Web Crypto support." : "Choose your own assessment to download feedback. Nothing is uploaded.";
}

function navigateTo(index) {
  if (!replayState.bundle) return;
  replayState.stage = Math.max(0, Math.min(index, replayState.stages.length - 1));
  renderStage();
  byId("replay-heading").focus({ preventScroll: true });
}

function renderMetrics(scenario) {
  const result = scenario.result;
  const usage = result.usage;
  const known = usage.calls_with_usage === usage.model_calls;
  const none = usage.model_calls > 0 && usage.calls_with_usage === 0;
  const suffix = known ? "" : "+";
  const metrics = byId("usage-metrics");
  metrics.replaceChildren();
  for (const [label, value] of [["Model requests", String(usage.model_calls)], ["Input tokens", none ? "Unknown" : `${usage.input_tokens.toLocaleString("en-US")}${suffix}`], ["Output tokens", none ? "Unknown" : `${usage.output_tokens.toLocaleString("en-US")}${suffix}`], ["Step durations total", duration(totalDuration(result))]]) {
    const pair = node("div", "metric");
    pair.append(node("dt", "", label), node("dd", "", value));
    metrics.append(pair);
  }
  byId("usage-note").textContent = replayState.bundle.recording_kind === "scripted" ? "Scripted recording. Any token figures are fixture values, not provider measurements; missing provider usage remains unknown." : `Provider usage reported for ${usage.calls_with_usage} of ${usage.model_calls} model requests. ${known ? "Token counts are recorded provider measurements." : "Missing usage is unknown, not zero. A + marks the reported portion only."} Durations are recorded wall-clock measurements; no price estimate is inferred.`;
  const steps = byId("execution-steps");
  steps.replaceChildren(dataTable(["Recorded step", "Status", "Duration", "Input / output tokens", "Read batch proposed"], result.steps.map(step => [humanize(step.name), humanize(step.status), duration(step.elapsed_ms), step.usage ? `${step.usage.input_tokens} / ${step.usage.output_tokens}` : step.name === "model_call" ? "Unknown" : "—", step.proposed_read_count ?? "—"])));
  const comparison = byId("strategy-comparison");
  comparison.replaceChildren();
  comparison.hidden = !scenario.fixed;
  if (scenario.fixed) {
    const fixed = scenario.fixed;
    comparison.append(node("h3", "", "Fixed and adaptive, on this case"));
    const reads = value => value.observations.filter(observation => observation.name !== "preloaded_event").length;
    const table = node("div", "table-scroll");
    table.append(dataTable(["Recorded measure", "Adaptive", "Fixed"], [
      ["Execution mode", humanize(result.mode), humanize(fixed.mode)],
      ["Completion", completionLabel(result), completionLabel(fixed)],
      ["Outcome", OUTCOME_LABELS.get(result.outcome), OUTCOME_LABELS.get(fixed.outcome)],
      ["Reason", reasonLabel(result), reasonLabel(fixed)],
      ["Model", result.model, fixed.model],
      ["Model requests", result.usage.model_calls, fixed.usage.model_calls],
      ["Tool observations", reads(result), reads(fixed)],
      ["Reported tokens", tokenTotal(result), tokenTotal(fixed)],
      ["Step durations total", duration(totalDuration(result)), duration(totalDuration(fixed))],
    ]));
    comparison.append(table, node("p", "small-copy", "One synthetic case, not a production benchmark. Unknown token usage is not counted as zero."));
  }
}

function renderProvenance(scenario) {
  const bundle = replayState.bundle;
  const kind = bundle.recording_kind === "bedrock" ? "Amazon Bedrock recording" : "Scripted recording";
  byId("recording-provenance").textContent = `${kind} · ${scenario.result.model} · Recorded ${bundle.recorded_at_utc}`;
  const metadata = byId("recording-metadata");
  metadata.replaceChildren();
  for (const [label, value] of [["Data provenance", "Synthetic"], ["Recording method", kind], ["Model", scenario.result.model], ["Run ID", scenario.result.run_id], ["Recorded at (UTC)", bundle.recorded_at_utc], ["Source commit", bundle.source_commit], ["Recording SHA-256", replayState.recordingHash ?? "Unavailable in this browser"]]) {
    const pair = node("div", "");
    pair.append(node("dt", "", label), node("dd", "", value));
    metadata.append(pair);
  }
  byId("recording-details").hidden = false;
}

function selectScenario(index) {
  replayState.selected = index;
  replayState.stage = 0;
  const scenario = replayState.bundle.cases[index];
  replayState.stages = buildStages(scenario.result);
  byId("scenario-question").textContent = scenario.question;
  byId("replay-review-form").reset();
  renderProvenance(scenario);
  renderMetrics(scenario);
  renderStage();
}

function buildFeedback(bundle, scenario, recordingHash, review, reviewedAt) {
  if (typeof recordingHash !== "string" || !/^[0-9a-f]{64}$/.test(recordingHash)) throw new Error("A recording fingerprint is required.");
  if (!["understandable", "useful", "edit", "reject"].includes(review.rating)) throw new Error("Choose your own assessment before downloading feedback.");
  if (typeof review.note !== "string" || review.note.length > 1000) throw new Error("Keep the review note to 1,000 characters or fewer.");
  const seconds = review.seconds === "" ? null : Number(review.seconds);
  if (seconds !== null && !number(seconds)) throw new Error("Review time must be a nonnegative number of seconds.");
  return {
    schema_version: "1",
    review_kind: "recorded_synthetic_investigation",
    reviewed_at_utc: reviewedAt,
    case_id: scenario.id,
    run_id: scenario.result.run_id,
    model: scenario.result.model,
    recording_kind: bundle.recording_kind,
    recording_sha256: recordingHash,
    recording_recorded_at_utc: bundle.recorded_at_utc,
    recording_source_commit: bundle.source_commit,
    rating: review.rating,
    approximate_seconds: seconds,
    note: review.note.trim(),
  };
}

function downloadReview(event) {
  event.preventDefault();
  try {
    if (!replayState.bundle || !replayState.stages[replayState.stage].final) throw new Error("Finish the replay before reviewing the result.");
    const feedback = buildFeedback(replayState.bundle, replayState.bundle.cases[replayState.selected], replayState.recordingHash, { rating: byId("review-rating").value, seconds: byId("review-seconds").value, note: byId("review-note").value }, new Date().toISOString());
    const file = new Blob([JSON.stringify(feedback, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(file);
    const link = node("a", "");
    link.href = url;
    link.download = "sentinelai-investigation-feedback.json";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
    byId("review-status").textContent = "Feedback download started. Nothing was uploaded. Share the file only if you choose to.";
  } catch (error) {
    byId("review-status").textContent = error.message;
  }
}

async function initializeReplay() {
  try {
    const response = await fetch("./adaptive-replays.json", { credentials: "omit", cache: "no-store", redirect: "error" });
    if (!response.ok) throw new Error("Recording unavailable");
    const bytes = await response.arrayBuffer();
    if (bytes.byteLength > REPLAY_LIMIT_BYTES) throw new Error("Recording too large");
    const bundle = validateBundle(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    replayState.bundle = bundle;
    if (globalThis.crypto?.subtle) {
      try {
        const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
        replayState.recordingHash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
      } catch { replayState.recordingHash = null; }
    }
    const picker = byId("scenario-select");
    picker.replaceChildren();
    bundle.cases.forEach((scenario, index) => {
      const option = node("option", "", scenario.title);
      option.value = String(index);
      picker.append(option);
    });
    byId("scenario-panel").hidden = false;
    byId("replay-workspace").hidden = false;
    byId("replay-message").hidden = true;
    selectScenario(0);
  } catch {
    byId("recording-provenance").textContent = "A valid recording has not been loaded.";
    byId("replay-message").textContent = "The recording is unavailable or invalid. Serve this page with its bundled adaptive-replays.json file to view the replay.";
    byId("replay-message").hidden = false;
  }
}

byId("scenario-select").addEventListener("change", event => {
  const index = Number(event.target.value);
  if (Number.isInteger(index) && index >= 0 && index < replayState.bundle.cases.length) selectScenario(index);
});
byId("previous-stage").addEventListener("click", () => navigateTo(replayState.stage - 1));
byId("next-stage").addEventListener("click", () => navigateTo(replayState.stage + 1));
byId("restart-replay").addEventListener("click", () => navigateTo(0));
byId("replay-review-form").addEventListener("submit", downloadReview);
const replayReady = initializeReplay();
