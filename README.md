# AI SAFEGUARD

**Cyber Resilience Demonstrator · Version 1.5**

AI SAFEGUARD is an experimental cyber-resilience project with two distinct layers:

- **Browser demonstrator:** classifies sample events, visualizes resilience metrics and trends, and stores demo history locally.
- **Developing monitoring platform:** introduces structured Linux SSH event ingestion, sensor credentials, durable storage, and an OIDC integration boundary.

The demonstrator is educational and browser-based. The platform is an early backend foundation. They are separate today, and the platform is not deployed or production-ready.

> **Prototype notice:** The prototype uses a general-purpose natural-language inference model, not a cybersecurity-trained or validated detector. It does not monitor systems or provide enterprise-grade security detection. Treat classifications and response suggestions as illustrative, not operational security advice.

## Features

- **AI event assessment:** uses an on-device zero-shot text-classification model to select a risk level and event category from predefined labels.
- **Model match scores:** displays separate relative scores for the selected risk and category. They are not calibrated probabilities or proof of a threat.
- **Visible fallback:** if model loading or inference fails, the page switches to the original keyword rules and labels the assessment and history record as fallback-generated.
- **MITRE ATT&CK context:** displays broad, illustrative tactic-level categories; these are not verified technique mappings and are not directly generated as authoritative framework mappings.
- **Dashboard:** shows total retained events, Critical and High counts, average severity, current resilience score, and the most common event category.
- **Trend monitoring:** summarizes events over rolling 24-hour, 7-day, and 30-day windows; compares risk counts with the previous 7 days; and tracks resilience-score snapshots.
- **Situation views:** highlights recent Critical events, category frequency, risk distribution, top-category share, and an illustrative security-posture label.
- **Charts page:** visualizes risk, category, and daily event counts from this browser's saved demo history.
- **Country map page:** an operator-only view designed to show aggregate country estimates from the platform; it does not display source IPs.
- **Risk summary and history:** shows risk counts and up to 25 recent events.
- **Report export:** downloads retained events, trend metrics, and summary as JSON or CSV.
- **Browser-based inference:** event text is processed in the browser; the model runtime and model files are downloaded from jsDelivr and Hugging Face on first use and cached by the browser. The app does not intentionally send event text to these services.
- **Linux monitor:** an optional, read-only Python utility watches local authentication logs for repeated failed SSH password attempts and reports the source address without claiming to identify a person.
- **Multi-tenant API foundation:** binds sensor tokens and event storage to organizations, checks operator membership on reads, and provides tenant-scoped analytics.
- **Local GeoIP enrichment:** optionally maps source IP ranges to country codes from a locally managed CSV at ingestion. The service does not send source addresses to a lookup service; the map presents aggregates only.
- **Responsive and accessible UI:** includes semantic sections, labelled inputs, keyboard focus indicators, and live status updates.

## Run locally

Open `index.html` from a local web server or publish it with GitHub Pages for the project home page. Select **Demo** to open `demo.html`, the browser demonstrator. The AI runtime is loaded as a browser module, so `file://` restrictions may prevent it from running when opened directly from disk. On first analysis, the browser needs network access to download the runtime and model weights; subsequent use may benefit from browser caching. No build process or separate application server is required.

The prototype uses Transformers.js 3.7.2 and the `Xenova/mobilebert-uncased-mnli` model. Model load time and compatibility depend on the browser and device. If downloading or inference fails, the page reports that AI is unavailable and uses the keyword fallback so assessment remains usable.

## Linux SSH monitor

The standalone `linux_monitor.py` watches new entries only in `/var/log/auth.log`, `/var/log/secure`, or the system journal. It raises a terminal alert after five failed SSH password attempts from one source within five minutes. It is read-only, needs no third-party packages, does not store raw log lines, and does not block addresses or identify people. Log access depends on the Linux distribution and account permissions; run it only on a computer you own or administer.

```sh
python3 linux_monitor.py
```

To select a source explicitly or adjust the alert threshold:

```sh
python3 linux_monitor.py --source file --log-file /var/log/auth.log --threshold 5 --window-seconds 300
python3 linux_monitor.py --source journal --threshold 8 --window-seconds 600
```

Stop with `Ctrl-C`. This small monitor detects only repeated failed SSH password logins; it is not an endpoint detection system, does not detect every attack, and can produce false positives. Review the underlying logs and investigate using your organization’s incident-response procedures.

## Central platform API foundation

The optional `platform/` service accepts structured sensor events and provides an OIDC-proxy-protected event read API. Read [`platform/README.md`](platform/README.md) for its threat boundaries, sensor enrollment, deployment setup, and outstanding production requirements. The API binds to loopback, and the Linux monitor can send alerts to it using an individually enrolled sensor token. It is not connected to the public browser dashboard yet.

The public [`charts.html`](charts.html) page reads only this browser's saved demo history. [`map.html`](map.html) is an operator view for a future same-origin, OIDC-protected platform deployment; it will not show platform data on the public GitHub Pages site. Country estimates require an operator-supplied local IP-range database. The included world-boundary map is simplified Natural Earth public-domain data; it contains no event or location data.

## How the metrics work

Event counts, category frequencies, risk distribution, and top-category share are based on the latest 25 retained events. Time metrics use valid event timestamps: “last 24 hours” and “last 7/30 days” are rolling windows from the current time; average daily events is the last-7-day total divided by seven. Risk trends compare the latest rolling seven days with the seven days before that; when the previous count is zero, a new count is shown as “New” rather than an invented percentage. The dashboard average risk is the arithmetic mean of severity points: Low = 1, Medium = 2, High = 3, and Critical = 4.

The resilience score is a separate demonstration value that changes with each assessment and resets when history is cleared. Score history stores up to 100 assessment snapshots. Security-posture labels are illustrative bands: Strong (90–100), Stable (75–89), Watch (50–74), and Elevated Risk (0–49); they are not a validated organizational risk measure. Most-frequent category and risk-distribution percentages are calculated from the retained event set. A tie for top category is displayed explicitly.

Classification scores are returned by a zero-shot model over the specific candidate labels in this prototype. They are relative model scores, not calibrated probabilities that a risk or event is real, and should not be compared across different label sets or model versions. The model is general-purpose and may misclassify security language. Response actions are static guidance selected from the assessment. Fallback assessments use transparent keyword rules and author-assigned heuristic scores; each record identifies whether it came from the AI model, the fallback rules, or an older legacy assessment. Older saved events retain their original risk, category, and legacy heuristic score; they are not silently reclassified. The MITRE ATT&CK labels are high-level illustrative context and should be checked against the official framework before use.

## Privacy and data

Events, the resilience score, and score snapshots are stored in this browser's `localStorage`; this data is not encrypted by the application and may be cleared by browser settings. Event text is passed to the local model in the browser and is not intentionally included in model-download requests. The page does contact jsDelivr and Hugging Face to load software/model files; as with any third-party browser code, this is not a guarantee against a compromised dependency or browser. Avoid entering secrets or sensitive personal information. Use **Clear history** to remove saved events and reset the score and trend baseline. Exported reports are downloaded to your device and are not uploaded. Older events without ISO timestamps are parsed from their saved date for time-based metrics where the browser can recognize that date.

## Project files

- [`index.html`](index.html) — project home page.
- [`support.html`](support.html) — funding appeal and provisional development budget.
- [`demo.html`](demo.html) — browser demonstrator with local model inference.
- [`charts.html`](charts.html) and [`map.html`](map.html) — local demo charts and the protected platform country-map view.
- [`assets/world-countries.geojson`](assets/world-countries.geojson) — simplified Natural Earth public-domain country boundaries for map rendering.
- [`assets/site.css`](assets/site.css) — shared navigation, skip link, focus, and responsive site-shell styles.
- [`ROADMAP.md`](ROADMAP.md) — v1.2–v1.5 status and future direction.
