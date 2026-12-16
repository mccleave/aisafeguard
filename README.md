# AI SAFEGUARD

**Cyber Resilience Demonstrator · Version 1.5**

AI SAFEGUARD is a single-file, browser-based prototype for entering security events, reviewing experimental on-device AI classifications, and tracking a small local event history. It is designed to be easy to demonstrate and publish with GitHub Pages.

> **Prototype notice:** The prototype uses a general-purpose natural-language inference model, not a cybersecurity-trained or validated detector. It does not monitor systems or provide enterprise-grade security detection. Treat classifications and response suggestions as illustrative, not operational security advice.

## Features

- **AI event assessment:** uses an on-device zero-shot text-classification model to select a risk level and event category from predefined labels.
- **Model match scores:** displays separate relative scores for the selected risk and category. They are not calibrated probabilities or proof of a threat.
- **Visible fallback:** if model loading or inference fails, the page switches to the original keyword rules and labels the assessment and history record as fallback-generated.
- **MITRE ATT&CK context:** displays broad, illustrative tactic-level categories; these are not verified technique mappings and are not directly generated as authoritative framework mappings.
- **Dashboard:** shows total retained events, Critical and High counts, average severity, current resilience score, and the most common event category.
- **Trend monitoring:** summarizes events over rolling 24-hour, 7-day, and 30-day windows; compares risk counts with the previous 7 days; and tracks resilience-score snapshots.
- **Situation views:** highlights recent Critical events, category frequency, risk distribution, top-category share, and an illustrative security-posture label.
- **Risk summary and history:** shows risk counts and up to 25 recent events.
- **Report export:** downloads retained events, trend metrics, and summary as JSON or CSV.
- **Browser-based inference:** event text is processed in the browser; the model runtime and model files are downloaded from jsDelivr and Hugging Face on first use and cached by the browser. The app does not intentionally send event text to these services.
- **Responsive and accessible UI:** includes semantic sections, labelled inputs, keyboard focus indicators, and live status updates.

## Run locally

Open `index.html` from a local web server or publish it with GitHub Pages. The AI runtime is loaded as a browser module, so `file://` restrictions may prevent it from running when opened directly from disk. On first analysis, the browser needs network access to download the runtime and model weights; subsequent use may benefit from browser caching. No build process or separate application server is required.

The prototype uses Transformers.js 3.7.2 and the `Xenova/mobilebert-uncased-mnli` model. Model load time and compatibility depend on the browser and device. If downloading or inference fails, the page reports that AI is unavailable and uses the keyword fallback so assessment remains usable.

## How the metrics work

Event counts, category frequencies, risk distribution, and top-category share are based on the latest 25 retained events. Time metrics use valid event timestamps: “last 24 hours” and “last 7/30 days” are rolling windows from the current time; average daily events is the last-7-day total divided by seven. Risk trends compare the latest rolling seven days with the seven days before that; when the previous count is zero, a new count is shown as “New” rather than an invented percentage. The dashboard average risk is the arithmetic mean of severity points: Low = 1, Medium = 2, High = 3, and Critical = 4.

The resilience score is a separate demonstration value that changes with each assessment and resets when history is cleared. Score history stores up to 100 assessment snapshots. Security-posture labels are illustrative bands: Strong (90–100), Stable (75–89), Watch (50–74), and Elevated Risk (0–49); they are not a validated organizational risk measure. Most-frequent category and risk-distribution percentages are calculated from the retained event set. A tie for top category is displayed explicitly.

Classification scores are returned by a zero-shot model over the specific candidate labels in this prototype. They are relative model scores, not calibrated probabilities that a risk or event is real, and should not be compared across different label sets or model versions. The model is general-purpose and may misclassify security language. Response actions are static guidance selected from the assessment. Fallback assessments use transparent keyword rules and author-assigned heuristic scores; each record identifies whether it came from the AI model, the fallback rules, or an older legacy assessment. Older saved events retain their original risk, category, and legacy heuristic score; they are not silently reclassified. The MITRE ATT&CK labels are high-level illustrative context and should be checked against the official framework before use.

## Privacy and data

Events, the resilience score, and score snapshots are stored in this browser's `localStorage`; this data is not encrypted by the application and may be cleared by browser settings. Event text is passed to the local model in the browser and is not intentionally included in model-download requests. The page does contact jsDelivr and Hugging Face to load software/model files; as with any third-party browser code, this is not a guarantee against a compromised dependency or browser. Avoid entering secrets or sensitive personal information. Use **Clear history** to remove saved events and reset the score and trend baseline. Exported reports are downloaded to your device and are not uploaded. Older events without ISO timestamps are parsed from their saved date for time-based metrics where the browser can recognize that date.

## Project files

- [`index.html`](index.html) — single-page GitHub Pages prototype with local model inference.
- [`ROADMAP.md`](ROADMAP.md) — v1.2–v1.5 status and future direction.
