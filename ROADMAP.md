# AI SAFEGUARD Development Roadmap

## v1.2 — Dashboard and reporting

**Status: Implemented.**

- Dashboard metrics, risk summary, and up to 25 retained events.
- JSON and CSV event report exports.
- Responsive static-site delivery.

## v1.3 — Explainable assessments

**Status: Implemented as the rule-based baseline.**

- Rule-match heuristic confidence with a non-probability disclaimer.
- Existing classifications and legacy scores retained for stored events.
- Illustrative ATT&CK context and static recommended actions.

## v1.4 — Trend analysis and resilience monitoring

**Status: Implemented.**

- Rolling event metrics, score snapshots, risk comparisons, posture bands, critical-event list, category frequency, risk distribution, and trend exports.
- Trend definitions and retained-history bounds documented in the README.

## v1.5 — On-device AI classification

**Status: Initial prototype implemented; model quality and browser compatibility require evaluation.**

- Run zero-shot text classification in the browser with Transformers.js and `Xenova/mobilebert-uncased-mnli`.
- Select a risk label and a broad event category from explicit candidate labels.
- Display separate relative model scores for risk and category; do not describe them as probabilities.
- Keep inference in-browser; load a versioned runtime and identified model source.
- Preserve historical legacy records without silently reclassifying their risk, category, or heuristic score.
- Fall back to the original keyword rules on model load, inference, or output-validation failures.
- Clearly show whether the AI model or fallback rules produced each result and record that engine in history and exports.

### Remaining work

- Evaluate the candidate label wording and model outputs against a reviewed set of representative, non-sensitive test events, including ambiguous and benign cases.
- Measure model download size, cold-start time, and inference latency on target mobile and desktop browsers.
- Review runtime/model provenance, licensing, integrity pinning, and update process before public production use.
- Consider keeping a rule-based demo mode only if it is explicitly labelled and users can distinguish its scores from model outputs.

### Limitations and data boundary

The selected model is general-purpose natural-language inference, not a cybersecurity-trained or validated detector. Model scores are label-relative outputs, not calibrated incident probabilities. Event text is processed in the browser and is not intentionally sent to model hosts; the page downloads JavaScript/model files from third parties. Browser local storage is not encrypted. Do not enter secrets or sensitive personal information.

## v1.6 — Incident playbooks

**Status: Proposed.**

- Add reviewed, structured response and recovery playbooks for supported event categories.
- Separate containment, investigation, recovery, and follow-up guidance.
- Keep all recommendations advisory; do not imply automated response.

## v2.0 — Validated AI-assisted analysis

**Status: Vision only.**

Any more capable AI analysis requires a defined privacy design, documented model/data provenance, representative evaluation, calibrated and carefully explained outputs, failure handling, and human review. No event text should be sent to a remote AI service without explicit consent and a documented data-handling design.
