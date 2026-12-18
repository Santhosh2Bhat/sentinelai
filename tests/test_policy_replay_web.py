import copy
import json
import shutil
import subprocess
import unittest
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "sentinelai" / "web" / "investigation.html"
SCRIPT = ROOT / "sentinelai" / "web" / "assets" / "investigation.js"
CSS = ROOT / "sentinelai" / "web" / "assets" / "investigation.css"


def replay_bundle():
    result = {
        "schema_version": "1", "mode": "adaptive", "outcome": "detection_mode_consistent",
        "next_check": "Confirm detection mode was intended before changing enforcement.",
        "event_ids": ["r001"], "artifact_ids": ["p001", "d001"], "guidance_ids": ["guide-77"],
        "model": "recording-test-model", "run_id": "00000000-0000-4000-8000-000000000001", "reason": "validated",
        "observations": [
            {"id": "o001", "name": "preloaded_event", "status": "ok", "refs": ["r001"], "data": {"record_id": "r001", "event_type": "intrusion", "timestamp": "2026-12-18T05:01:00Z", "inline_result": "would_block"}},
            {"id": "o002", "name": "read_policy_snapshot", "status": "ok", "refs": ["p001"], "data": {"id": "p001", "revision": "rev-1", "inspection_mode": "detection", "rule_action": "block", "valid_from": "2026-12-18T00:00:00Z", "valid_until": None}},
            {"id": "o003", "name": "read_deployment_history", "status": "ok", "refs": ["d001"], "data": {"id": "d001", "entries": [{"revision": "rev-1", "effective_from": "2026-12-18T00:00:00Z"}]}},
            {"id": "o004", "name": "search_guidance", "status": "ok", "refs": ["guide-77"], "data": {"release": "7.7", "guidance": [{"id": "guide-77", "title": "<img src=x onerror=alert(1)>", "text": "Synthetic guidance text.", "source_section": "Inspection mode", "source_url": "https://www.cisco.com/c/en/us/td/docs/security/test.html"}, {"title": "Unsafe link", "text": "Literal content", "source_url": "javascript:alert(1)"}]}},
        ],
        "steps": [
            {"name": "model_call", "status": "ok", "elapsed_ms": 55, "usage": {"input_tokens": 23, "output_tokens": 5}},
            {"name": "read_policy_snapshot", "status": "ok", "elapsed_ms": 2},
            {"name": "model_call", "status": "ok", "elapsed_ms": 44},
            {"name": "read_deployment_history", "status": "ok", "elapsed_ms": 3},
            {"name": "model_call", "status": "ok", "elapsed_ms": 33},
            {"name": "search_guidance", "status": "ok", "elapsed_ms": 4},
            {"name": "model_call", "status": "ok", "elapsed_ms": 22},
            {"name": "finish", "status": "ok", "elapsed_ms": 1},
        ],
        "usage": {"model_calls": 4, "calls_with_usage": 1, "input_tokens": 23, "output_tokens": 5},
    }
    fixed = copy.deepcopy(result)
    fixed["mode"] = "fixed"
    fixed["usage"] = {"model_calls": 1, "calls_with_usage": 0, "input_tokens": 0, "output_tokens": 0}
    second = copy.deepcopy(result)
    second["run_id"] = "00000000-0000-4000-8000-000000000002"
    return {
        "schema_version": "1", "provenance": "synthetic", "recording_kind": "bedrock",
        "recorded_at_utc": "2026-12-18T05:05:00Z", "source_commit": "a" * 40,
        "cases": [
            {"id": "demo-detection", "title": "Detection mode", "question": "Why was this event logged as Would Block?", "result": result, "fixed": fixed},
            {"id": "demo-other", "title": "Another synthetic scenario", "question": "Which records support this next check?", "result": second},
        ],
    }


class ReplayHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.scripts = []
        self.stylesheets = []
        self.inline_handlers = []
        self.selected_ratings = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag == "script":
            self.scripts.append(attrs.get("src"))
        if tag == "link" and attrs.get("rel") == "stylesheet":
            self.stylesheets.append(attrs.get("href"))
        self.inline_handlers.extend(key for key in attrs if key.startswith("on"))
        if tag == "option" and "selected" in attrs:
            self.selected_ratings.append(attrs.get("value"))


VM_TEST = r"""
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { createHash, webcrypto } = require('node:crypto');
const source = fs.readFileSync(process.argv[1], 'utf8');
const html = fs.readFileSync(process.argv[2], 'utf8');
const raw = fs.readFileSync(0, 'utf8');
const bundle = JSON.parse(raw);
const elements = new Map();
const downloads = [];
const files = new Map();
const requests = [];

class Element {
  constructor(tag) {
    this.tagName = tag.toUpperCase(); this.children = []; this.attributes = new Map();
    this.listeners = new Map(); this.dataset = {}; this.value = ''; this.disabled = false;
    this.hidden = false; this._text = ''; this.parent = null;
  }
  set id(value) { this._id = value; elements.set(value, this); }
  get id() { return this._id; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(' '); }
  set innerHTML(_) { throw new Error('Unsafe DOM sink'); }
  set outerHTML(_) { throw new Error('Unsafe DOM sink'); }
  append(...nodes) { for (const child of nodes) { child.parent = this; this.children.push(child); } }
  replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
  setAttribute(name, value) { this.attributes.set(name, value); }
  getAttribute(name) { return this.attributes.get(name); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  querySelector(tag) {
    for (const child of this.children) {
      if (child.tagName.toLowerCase() === tag) return child;
      const found = child.querySelector(tag); if (found) return found;
    }
    return null;
  }
  focus() { this.focused = true; }
  scrollIntoView() { this.scrolled = true; }
  click() {
    if (this.download) downloads.push({ filename: this.download, file: files.get(this.href) });
    else this.listeners.get('click')?.({ target: this });
  }
  remove() { if (this.parent) this.parent.children = this.parent.children.filter(child => child !== this); }
  reset() { for (const id of ['review-rating', 'review-seconds', 'review-note']) elements.get(id).value = ''; }
}
for (const match of html.matchAll(/<([a-z][a-z0-9]*)\b[^>]*\bid="([^"]+)"[^>]*>/g)) {
  const element = new Element(match[1]); element.id = match[2];
  element.hidden = /\bhidden\b/.test(match[0]); element.disabled = /\bdisabled\b/.test(match[0]);
}
const document = { body: new Element('body'), createElement: tag => new Element(tag), getElementById: id => elements.get(id) || null };
class LocalURL extends URL {}
LocalURL.createObjectURL = file => { const url = `blob:test-${files.size}`; files.set(url, file); return url; };
LocalURL.revokeObjectURL = () => {};
const bytes = Buffer.from(raw);
const context = vm.createContext({ document, URL: LocalURL, Blob, TextDecoder, Uint8Array, crypto: webcrypto, setTimeout,
  fetch: async (url, options) => { requests.push({ url, options }); return { ok: true, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) }; }
});
const run = expression => vm.runInContext(expression, context);
const get = id => elements.get(id);
const allNodes = element => [element, ...element.children.flatMap(allNodes)];

(async () => {
  vm.runInContext(source, context);
  await run('replayReady');
  assert.equal(get('replay-message').hidden, true);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, './adaptive-replays.json');
  assert.equal(requests[0].options.credentials, 'omit');
  assert.equal(requests[0].options.redirect, 'error');
  assert.equal(get('scenario-select').children.length, 2);
  assert.match(get('recording-provenance').textContent, /Amazon Bedrock recording.*recording-test-model/);
  assert.match(get('recording-metadata').textContent, /a{40}/);
  assert.equal(run('replayState.recordingHash'), createHash('sha256').update(bytes).digest('hex'));
  assert.equal(get('replay-heading').textContent, 'Recorded intrusion event');
  assert.equal(get('previous-stage').disabled, true);
  assert.equal(get('review-fields').disabled, true);
  assert.equal(get('observation-sources').children.length, 1);
  assert.equal(get('tool-timeline').children.length, 5);
  assert.match(get('usage-metrics').textContent, /23\+/);
  assert.match(get('usage-note').textContent, /unknown, not zero/);
  assert.match(get('strategy-comparison').textContent, /Unknown/);

  for (const bad of ['javascript:alert(1)', 'http://www.cisco.com/test', 'https://cisco.com.attacker.test/',
                     'https://user:password@www.cisco.com/', 'https://www.cisco.com:444/', 'https://notcisco.com/']) {
    context.bad = bad; assert.equal(run('safeGuidanceURL(bad)'), null);
  }
  assert.equal(run('safeGuidanceURL("https://www.cisco.com/test")'), 'https://www.cisco.com/test');
  assert.throws(() => run('validateBundle({...replayState.bundle, provenance: "real-pilot"})'));
  const stages = run('buildStages(replayState.bundle.cases[0].result)');
  assert.equal(stages[1].step.elapsed_ms, 2);
  assert.equal(stages[1].modelStep.elapsed_ms, 55);
  assert.equal(stages[2].step.elapsed_ms, 3);
  assert.equal(stages[3].step.elapsed_ms, 4);

  get('next-stage').click();
  assert.equal(get('replay-heading').textContent, 'Read policy snapshot');
  assert.equal(get('observation-sources').children.length, 2);
  assert.match(get('stage-content').textContent, /detection/);
  assert.match(get('stage-content').textContent, /2 ms/);
  assert.equal(get('previous-stage').disabled, false);
  get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
  assert.equal(downloads.length, 0);
  assert.match(get('review-status').textContent, /Finish the replay/);

  run('navigateTo(3)');
  assert.match(get('stage-content').textContent, /<img src=x onerror=alert\(1\)>/);
  const guidanceNodes = allNodes(get('stage-content'));
  assert.equal(guidanceNodes.filter(element => ['IMG', 'SCRIPT'].includes(element.tagName)).length, 0);
  const links = guidanceNodes.filter(element => element.tagName === 'A');
  assert.equal(links.length, 1);
  assert.equal(links[0].rel, 'noopener noreferrer');
  assert.match(links[0].href, /^https:\/\/www\.cisco\.com\//);

  get('next-stage').click();
  assert.equal(get('replay-heading').textContent, 'Validated handoff');
  assert.equal(get('next-stage').disabled, true);
  assert.equal(get('review-fields').disabled, false);
  assert.equal(get('observation-sources').children.length, 4);
  assert.match(get('stage-content').textContent, /Approved next check/);
  const citation = allNodes(get('stage-content')).find(element => element.tagName === 'BUTTON');
  citation.click();
  assert.equal(get('observation-source-0').open, true);
  assert.equal(get('observation-source-0').querySelector('summary').focused, true);

  get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
  assert.equal(downloads.length, 0);
  assert.match(get('review-status').textContent, /Choose your own assessment/);
  get('review-rating').value = 'useful';
  get('review-seconds').value = '-1';
  get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
  assert.equal(downloads.length, 0);
  get('review-seconds').value = '27.5';
  get('review-note').value = 'x'.repeat(1001);
  get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
  assert.equal(downloads.length, 0);
  get('review-note').value = 'I reviewed the cited event.';
  get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].filename, 'sentinelai-investigation-feedback.json');
  const feedback = JSON.parse(await downloads[0].file.text());
  assert.equal(feedback.case_id, bundle.cases[0].id);
  assert.equal(feedback.run_id, bundle.cases[0].result.run_id);
  assert.equal(feedback.model, 'recording-test-model');
  assert.equal(feedback.rating, 'useful');
  assert.equal(feedback.approximate_seconds, 27.5);
  assert.equal(feedback.note, 'I reviewed the cited event.');
  assert.equal(feedback.recording_sha256, createHash('sha256').update(bytes).digest('hex'));
  assert.match(get('review-status').textContent, /Nothing was uploaded/);
  assert.equal(requests.length, 1);

  run('selectScenario(1)');
  assert.equal(get('review-rating').value, '');
  assert.equal(get('review-note').value, '');
  assert.equal(get('review-seconds').value, '');
  assert.equal(get('review-fields').disabled, true);
  assert.equal(get('strategy-comparison').hidden, true);
  assert.equal(get('observation-sources').children.length, 1);
  run('navigateTo(999)');
  assert.equal(run('replayState.stage'), 4);
  get('restart-replay').click();
  assert.equal(run('replayState.stage'), 0);
  assert.equal(get('previous-stage').disabled, true);
  assert.equal(requests.length, 1);
  console.log('Replay navigation, safe sources, provenance, unknown usage, and explicit local feedback passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
"""


class PolicyReplayWebTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_read_batch_shows_proposal_count_without_claiming_unexecuted_reads(self):
        bundle = replay_bundle()
        bundle["cases"][0]["result"]["steps"][0]["proposed_read_count"] = 3
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          vm.runInContext(source, context);
          await run('replayReady');
          run('navigateTo(1)');
          assert.match(get('stage-content').textContent, /model proposed 3 reads/);
          assert.match(get('stage-content').textContent, /selected its first read/);
          assert.match(get('stage-content').textContent, /Other proposed reads were not executed/);
          assert.equal(get('observation-sources').children.length, 2);
          assert.match(get('execution-steps').textContent, /Read batch proposed/);
          assert.equal(requests.length, 1);
          for (const invalid of [1, 5, true, 'private-text']) {
            context.invalid = invalid;
            assert.throws(() => run('validateResult({...replayState.bundle.cases[0].result, steps: [{name: "model_call", status: "ok", elapsed_ms: 1, proposed_read_count: invalid}]})'));
          }
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        result = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(bundle), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_page_is_standalone_accessible_and_reviews_start_blank(self):
        html = PAGE.read_text(encoding="utf-8")
        parsed = ReplayHTML()
        parsed.feed(html)
        self.assertEqual(parsed.stylesheets, ["/assets/investigation.css"])
        self.assertEqual(parsed.scripts, ["/assets/investigation.js"])
        self.assertFalse(parsed.inline_handlers)
        self.assertFalse(parsed.selected_ratings)
        self.assertIn("Recorded synthetic investigation — no live AI calls", html)
        self.assertIn('href="./"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn('id="review-fields" disabled', html)
        self.assertIn('id="review-note" rows="3" maxlength="1000"', html)
        self.assertTrue(CSS.is_file())

    def test_script_has_no_network_write_or_unsafe_dom_sinks(self):
        script = SCRIPT.read_text(encoding="utf-8")
        for forbidden in ("innerHTML", "outerHTML", "document.write", "eval(", "new Function", "localStorage", "sessionStorage", "sendBeacon", "XMLHttpRequest"):
            self.assertNotIn(forbidden, script)
        self.assertEqual(script.count("fetch("), 1)
        self.assertIn('fetch("./adaptive-replays.json"', script)
        self.assertIn('link.rel = "noopener noreferrer"', script)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_navigation_citations_usage_and_feedback_in_javascript_vm(self):
        result = subprocess.run([shutil.which("node"), "-e", VM_TEST, str(SCRIPT), str(PAGE)], input=json.dumps(replay_bundle()), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("explicit local feedback passed", result.stdout)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_fallback_is_a_safe_stop_distinct_from_a_completed_abstention(self):
        bundle = replay_bundle()
        fallback = bundle["cases"][0]["result"]
        fallback.update(mode="fallback", outcome="insufficient_evidence", reason="invalid_tool_call",
                        next_check="Collect the event-time policy and deployment records.")
        fallback["observations"] = fallback["observations"][:2]
        fixed = bundle["cases"][0]["fixed"]
        fixed.update(outcome="insufficient_evidence", reason="verified_handoff")
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          vm.runInContext(source, context);
          await run('replayReady');
          const rows = allNodes(get('strategy-comparison')).filter(element => element.tagName === 'TR')
            .map(row => row.children.map(cell => cell.textContent));
          const row = label => rows.find(cells => cells[0] === label);
          assert.deepEqual(row('Execution mode'), ['Execution mode', 'Fallback', 'Fixed']);
          assert.deepEqual(row('Completion'), ['Completion', 'Safe stop · no AI finding accepted', 'Completed · evidence checks passed']);
          assert.deepEqual(row('Outcome'), ['Outcome', 'More evidence is needed', 'More evidence is needed']);
          assert.deepEqual(row('Reason'), ['Reason', 'Invalid model tool response', 'Evidence checks passed']);
          assert.match(get('tool-timeline').children.at(-1).textContent, /Safe stop.*No AI finding accepted/);
          assert.doesNotMatch(get('tool-timeline').children.at(-1).textContent, /Validated/);
          run('navigateTo(1)');
          assert.equal(get('next-stage').textContent, 'View safe stop →');
          assert.equal(get('review-fields').disabled, true);
          get('next-stage').click();
          assert.equal(get('replay-heading').textContent, 'Safe stop');
          assert.equal(get('stage-status').textContent, 'Safe stop');
          assert.equal(get('stage-status').dataset.status, 'fallback');
          assert.match(get('stage-description').textContent, /stopped safely without accepting an AI finding/);
          assert.doesNotMatch(get('stage-description').textContent, /checked this bounded conclusion/);
          assert.match(get('stage-content').textContent, /Safe stop: no AI finding accepted/);
          assert.match(get('stage-content').textContent, /Recorded outcome: More evidence is needed/);
          assert.match(get('stage-content').textContent, /Next evidence check/);
          assert.match(get('stage-content').textContent, /Collect the event-time policy and deployment records\./);
          assert.match(get('stage-content').textContent, /Stop reason: Invalid model tool response/);
          assert.doesNotMatch(get('stage-content').textContent, /Approved next check|Application-validated recommendation/);
          assert.equal(get('next-stage').disabled, true);
          assert.equal(get('review-fields').disabled, false);
          for (const id of ['review-rating', 'review-seconds', 'review-note']) assert.equal(get(id).value, '');
          get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
          assert.equal(downloads.length, 0);
          assert.match(get('review-status').textContent, /Choose your own assessment/);
          get('review-rating').value = 'reject';
          get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
          assert.equal(downloads.length, 1);
          const feedback = JSON.parse(await downloads[0].file.text());
          assert.equal(feedback.run_id, bundle.cases[0].result.run_id);
          assert.equal(feedback.rating, 'reject');
          assert.equal(feedback.note, '');
          assert.equal(feedback.approximate_seconds, null);
          assert.equal(requests.length, 1);
          run('selectScenario(1)');
          for (const id of ['review-rating', 'review-seconds', 'review-note']) assert.equal(get(id).value, '');
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        result = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(bundle), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_safe_stop_without_observations_and_fixed_side_fallback(self):
        bundle = replay_bundle()
        result = bundle["cases"][0]["result"]
        result.update(mode="fallback", outcome="insufficient_evidence", reason="model_unavailable")
        result["observations"] = []
        for key in ("event_ids", "artifact_ids", "guidance_ids"):
            result[key] = []
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          vm.runInContext(source, context);
          await run('replayReady');
          assert.equal(get('tool-timeline').children.length, 1);
          assert.equal(get('replay-heading').textContent, 'Safe stop');
          assert.match(get('stage-content').textContent, /Stop reason: Model unavailable/);
          assert.match(get('observation-sources').textContent, /No source observation was recorded/);
          assert.equal(get('previous-stage').disabled, true);
          assert.equal(get('next-stage').disabled, true);
          assert.equal(get('review-fields').disabled, false);
          assert.equal(get('review-rating').value, '');
          run('replayState.bundle.cases[0].fixed = replayState.bundle.cases[0].result; replayState.bundle.cases[0].result = {...replayState.bundle.cases[1].result, outcome: "insufficient_evidence", reason: "verified_handoff"}; selectScenario(0)');
          const rows = allNodes(get('strategy-comparison')).filter(element => element.tagName === 'TR')
            .map(row => row.children.map(cell => cell.textContent));
          const row = label => rows.find(cells => cells[0] === label);
          assert.deepEqual(row('Execution mode'), ['Execution mode', 'Adaptive', 'Fallback']);
          assert.deepEqual(row('Completion'), ['Completion', 'Completed · evidence checks passed', 'Safe stop · no AI finding accepted']);
          assert.deepEqual(row('Outcome'), ['Outcome', 'More evidence is needed', 'More evidence is needed']);
          run('navigateTo(999)');
          assert.equal(get('replay-heading').textContent, 'Validated handoff');
          assert.match(get('stage-content').textContent, /Approved next check/);
          assert.equal(requests.length, 1);
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        completed = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(bundle), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_unknown_stop_reasons_do_not_expose_arbitrary_recorded_error_details(self):
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          vm.runInContext(source, context);
          await run('replayReady');
          run('navigateTo(999)');
          assert.equal(get('replay-heading').textContent, 'Safe stop');
          assert.match(get('stage-content').textContent, /Stop reason: Investigation stopped/);
          for (const id of ['stage-content', 'strategy-comparison', 'tool-timeline']) {
            assert.equal(get(id).textContent.includes(bundle.cases[0].result.reason), false);
            assert.equal(allNodes(get(id)).some(element => ['IMG', 'SCRIPT'].includes(element.tagName)), false);
          }
          assert.equal(get('review-rating').value, '');
          assert.equal(downloads.length, 0);
          assert.equal(requests.length, 1);
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        for reason in ("<img src=x onerror=alert(1)>", "private_provider_error_details"):
            with self.subTest(reason=reason):
                bundle = replay_bundle()
                bundle["cases"][0]["result"].update(mode="fallback", outcome="insufficient_evidence", reason=reason)
                result = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(bundle), cwd=ROOT, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_invalid_recording_fails_closed_without_showing_untrusted_error_data(self):
        bundle = replay_bundle()
        bundle["provenance"] = "private-untrusted-source-value"
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          vm.runInContext(source, context);
          await run('replayReady');
          assert.equal(get('replay-workspace').hidden, true);
          assert.equal(get('scenario-panel').hidden, true);
          assert.equal(get('review-fields').disabled, true);
          assert.match(get('replay-message').textContent, /unavailable or invalid/);
          assert.equal(get('replay-message').textContent.includes('private-untrusted-source-value'), false);
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        result = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(bundle), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for the replay interaction test")
    def test_browser_without_web_crypto_can_replay_but_cannot_export_unattributed_feedback(self):
        script = VM_TEST.split("(async () => {", 1)[0] + r"""
        (async () => {
          context.crypto = {};
          vm.runInContext(source, context);
          await run('replayReady');
          assert.equal(get('replay-message').hidden, true);
          run('navigateTo(999)');
          assert.equal(get('replay-heading').textContent, 'Validated handoff');
          assert.equal(get('review-fields').disabled, true);
          assert.match(get('review-status').textContent, /fingerprint is required/);
          get('review-rating').value = 'useful';
          get('replay-review-form').listeners.get('submit')({ preventDefault() {} });
          assert.equal(downloads.length, 0);
          assert.equal(requests.length, 1);
        })().catch(error => { console.error(error); process.exitCode = 1; });
        """
        result = subprocess.run([shutil.which("node"), "-e", script, str(SCRIPT), str(PAGE)], input=json.dumps(replay_bundle()), cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
