# 📧 Email Assessor: Local Phishing & Link Sandboxing Dashboard

Email Assessor is a **local-first** Human-in-the-Loop (HITL) email security dashboard and CLI assistant. It parses raw email or EML content, hashes attachments, evaluates sender/authentication/link indicators, and runs a local calibrated TF-IDF text classifier. Optional Playwright link tracing can map redirects and capture webpage screenshots after an analyst explicitly selects a link.

## Quick start for Windows

If you have the Windows build, double-click **EmailAssessor.exe**. Leave its console open while you work. The app uses installed Playwright Chromium when available and otherwise opens your default browser. Press **Ctrl+C** in the console to stop the server.

If you downloaded the source ZIP, extract it first. With **Python 3.13** installed, double-click **Start Email Assessor.cmd**. The launcher creates a project environment and installs dependencies on the first run. No administrator access is needed.

1. Select **Try an example** or drop a single .eml or .txt file into the message box. Pasting the original email with headers also works.
2. Press **Check email** or **Ctrl+Enter**. Higher scores indicate more risk. Verify unexpected requests independently even when a message looks safe.
3. Use **Clear** to start over. Submitting a correction saves message details in the local feedback log and retrains the model.

Ordinary checks work offline. Optional link previews contact external sites and can reveal your IP address and tracking tokens. To install their browser engine, run `.\EmailAssessor.exe --install-browser` in PowerShell from the executable’s folder, or use `python web_app.py --install-browser` from source. Use `--no-browser` to start the server without opening a window.

The app accepts files up to 10 MB. It declines to score messages exceeding 250,000 extracted text characters, 500 MIME parts, 100 attachments or 100 distinct link and label pairs. It cannot verify sender identity from pasted text or establish that attachments are malware-free.

---

# Preview images (Using fake information):

### 🖥️ Core Dashboard Layouts
| Light Mode Dashboard | Dark Mode Analytics |
| :---: | :---: |
| <img src="https://github.com/user-attachments/assets/4d739cd3-8285-4b44-8e97-72cf4ff623da" width="100%" /> | <img src="https://github.com/user-attachments/assets/8773d602-707c-4a9b-98cf-779d735c01a8" width="100%" /> |

### 🔍 Deep Dive & Sandbox Views
| Forensics & Cross-Log Alerts | Email Sandbox Viewer |
| :---: | :---: |
| <img src="https://github.com/user-attachments/assets/20ca0efd-8c60-445c-b569-66dc9538ad5c" width="80%" /> | <img src="https://github.com/user-attachments/assets/4b7abd69-217a-4e61-9415-34c4fd20d624" width="80%" /> |

### 📊 Logs & Indicators
| Feature / Log Breakdowns |
| :---: |
| <img src="https://github.com/user-attachments/assets/5c97493c-d836-44d8-bfb8-9f5f1b420b3d" width="70%" /> |
| <img src="https://github.com/user-attachments/assets/1ccac1f1-c193-4f23-a26b-1fbde57e6300" width="70%" /> |
| <img src="https://github.com/user-attachments/assets/29220243-e3c3-4ffa-9ae7-91f874d511f6" width="70%" /> |

---

## 🔒 Privacy & Local-First Architecture

Unlike cloud-based security products, Email Assessor is designed with privacy and local security as its core principles:

1. **No Cloud Classification API:** Email bodies, headers, attachment hashes, feedback, and model inference remain local. The app does not send email content to a cloud LLM or remote scanning service.
2. **Localhost Binding:** Native runs bind strictly to `127.0.0.1` (normally port 5000; an OS-selected loopback port is used if 5000 is busy). This keeps the dashboard inaccessible from your LAN or Wi-Fi network. Docker maps its fixed port only to host loopback.
3. **Private Local Datasets:** Logged training discrepancies and whitelist entries stay in the project data directory for source/Docker runs and `%LOCALAPPDATA%\EmailAssessor` for packaged Windows runs. No telemetry is gathered or transmitted.
4. **Explicit Network Boundary:** Domain lookups are off by default. Set `EMAIL_ASSESSOR_DNS=1` before launching to allow bounded lookups that disclose domain names to your resolver. HTTP(S) requests to a destination occur only when you explicitly start a screenshot, redirect trace, or live sandbox action. The dashboard itself uses local/system fonts and does not load third-party UI assets.

The native/local dashboard has no multi-user authentication layer because it is intentionally loopback-only. Do not expose it on a public or shared network without adding authentication, TLS, and a production WSGI deployment.

### Model Quality Snapshot

We compared the prior model with three variants on 494 unique bundled messages using five repeats of five-fold cross-validation. Each normalized subject stays in one fold. The selected model uses character sequences that can cross word boundaries and fits the final classifier on all training examples after out-of-fold calibration.

| Mean metric | Previous | Selected |
|---|---:|---:|
| Accuracy | 95.8% | 96.2% |
| Macro F1 | 92.7% | 93.5% |
| Malicious recall | 83.3% | 86.9% |
| Spam recall | 91.6% | 92.4% |
| Safe recall | 98.6% | 98.4% |

Safe recall declined slightly. These folds informed model selection, so the estimates may be optimistic. An independent test set is still needed.

These are local corpus estimates for the text model—not an external benchmark or a guarantee about live email. The Spam class now includes 61 varied, curated synthetic commercial/bulk-mail examples (79 deduplicated Spam messages total); this improves category coverage but is not a substitute for evaluation on an independent, current real-world corpus. Deterministic attachment, authentication, and deceptive-link rules are evaluated separately by regression tests. Re-run the grouped evaluation with:

```powershell
python -c "from data.download_and_train import estimate_accuracy, load_seed; print(estimate_accuracy(load_seed()))"
```

---

## 🛡️ Hardened Browser Sandbox (Link Tracing & Live Sandbox Security)

Link previews run a separate headless Chromium instance using **Playwright**. These controls reduce exposure but cannot guarantee safe browsing.

* **1. SSRF Mitigation:** The backend resolves every target hostname and rejects a request if any returned address is non-public, including loopback, private, link-local, and reserved ranges. Context-wide Playwright routing revalidates requests from pages and popups, blocks service workers and downloads, and separately validates WebSocket destinations. This materially reduces SSRF and rebinding risk, but browser sandboxing is defense-in-depth—not a guarantee against every browser or DNS exploit.
* **2. Docker Gateway & Local-Name Blockers:** Explicit local hostnames such as `host.docker.internal`, `gateway.docker.internal`, `host.wsl`, `.local`, `.internal`, `.home`, and `.lan` are rejected alongside non-public resolved addresses.
* **3. Execution Process Isolation & Active Sandboxing:** Chromium runs with the native browser sandbox fully enabled (do NOT run with `--no-sandbox` flags). It does not share cookies, session tokens, login history, cache, or credentials with your default web browser.
* **4. Resource Controls:** Chromium's V8 JavaScript heap is capped at 512 MB. Docker additionally applies a 2 GB container memory limit. These controls reduce denial-of-service impact but cannot guarantee that a hostile page never consumes excessive resources.
* **5. Screenshot previews.** Live mode sends interactions to Playwright and displays screenshots in the dashboard. The destination runs in a browser process on the host or in Docker. Never enter credentials or personal data.
* **6. Stripped Device & Sensor Permissions:** All active device integrations are completely disabled:
  * Camera, Microphone, and Midi Access: Blocked.
  * Geolocation, Push Notifications, and Clipboard: Blocked.
* **7. Escape & Popup Reduction:** Chromium launches with popup/new-content and audio restrictions, and the dashboard uses a strict Content Security Policy plus `<base target="_self">`. Destination content is returned to the dashboard as PNG data rather than embedded active page code.
* **8. Volatile Session Lifecycles:** Closing the sandbox modal requests immediate teardown of the Playwright instance, destroying its browser context, session memory, local storage, and volatile cache as soon as the current browser action releases.
* **9. Site Compatibility:** Playwright contexts use a standard desktop user agent and locale. Some sites can still detect or block automated browsers, so link previews are best-effort rather than guaranteed.
* **10. Browser profile.** The dedicated app window uses a temporary profile. When the app falls back to your default browser, that browser's usual extensions and settings apply.

---

## 🐋 Docker Deployment (Recommended for Maximum Security)

> [!IMPORTANT]
> Docker adds an isolation boundary around Chromium. The supplied configuration grants SYS_ADMIN, so review the container settings and avoid opening live links when a local scan is sufficient.

### Why Docker is More Secure

| Protection Layer | Standalone EXE | Docker Container |
|:---|:---:|:---:|
| Chromium browser sandbox | ✅ | ✅ |
| SSRF / DNS rebinding blockers | ✅ | ✅ |
| Resource memory caps | ✅ | ✅ |
| OS-level process isolation | ❌ | ✅ |
| Read-only filesystem | ❌ | ✅ |
| Linux capability drops | ❌ | ✅ |
| Network egress filtering | App-level | App-level + Docker bridge |
| Disposable environment | ❌ | ✅ |
| Privilege escalation prevention | ❌ | ✅ |

### Prerequisites

1. Install [**Docker Desktop**](https://www.docker.com/products/docker-desktop/) for your operating system.
2. Ensure Docker Desktop is running before proceeding.

### Quick Start (One Command)

```powershell
# Clone the repository and launch
git clone https://github.com/alsoedgar/machine-learning-email-project.git
cd machine-learning-email-project
docker compose up --build -d
```

The first build will:
- Install all Python dependencies
- Download and install the Playwright Chromium browser (~140MB)
- Validate the bundled seed dataset (the writable model is trained on first start)
- Set up the non-root user and filesystem permissions

Once built, the dashboard is available at: 👉 **[http://127.0.0.1:5000](http://127.0.0.1:5000)**

### Docker Security Hardening Details

The included `docker-compose.yml` enforces the following security controls:

| Control | Configuration | Purpose |
|:---|:---|:---|
| **Non-root user** | `UID 10001`, no login shell | Prevents container-escape exploits from writing to host OS files |
| **Read-only filesystem** | `read_only: true` | Malware cannot persist on the container disk |
| **tmpfs mounts** | `/tmp` and `/run` (noexec, nosuid) | Writable scratch space with no execute permission |
| **Capability profile** | `cap_drop: ALL`, `cap_add: SYS_ADMIN` | Drops defaults, then restores the broad capability required by this Chromium sandbox profile; treat this as a security tradeoff |
| **No privilege escalation** | `no-new-privileges: true` | Blocks setuid binaries from elevating permissions |
| **CPU/Memory limits** | 2 CPUs, 2GB RAM max | Prevents crash-loops from freezing your host OS |
| **Isolated bridge** | Dedicated `sandbox-net` bridge | Separates the service from the default bridge; outbound access remains enabled for explicit link previews |
| **Loopback-only ports** | `127.0.0.1:5000:5000` | Dashboard is inaccessible from your LAN/Wi-Fi |
| **Log rotation** | 10MB max, 3 files | Prevents disk exhaustion from verbose output |
| **Health checks** | Every 30s via curl | Reports an unhealthy service; the restart policy separately restarts crashed processes |

### Container Management Commands

```powershell
# Start the container (first time or after changes)
docker compose up --build -d

# View live logs
docker compose logs -f email-assessor

# Stop the container
docker compose down

# Full reset — destroy all data, volumes, and cached state
docker compose down --volumes --rmi all
docker compose up --build -d
```

> [!TIP]
> Periodically reset the container to a clean slate to destroy any persistent artifacts. Run:
> ```powershell
> docker compose down --volumes && docker compose up -d --build
> ```

---

## 📂 Project Directory Structure & Key Elements

Here is what each component of the project does:

```
├── web_app.py               # Flask server hosting the local web dashboard and API endpoints
├── cli.py                   # Command-line interface for analyzing emails directly in the terminal
├── analyzer.py              # Core EmailAnalyzer orchestrating parsing, heuristics, ML predictions, and Playwright tracing
├── test_analyzer.py         # Core parser, heuristics, model, and integration tests
├── test_regressions.py      # Security, API, HTML-only, attachment, and OOV regressions
├── requirements.txt         # List of Python dependencies (Flask, Playwright, BeautifulSoup, etc.)
├── Dockerfile               # Multi-stage production Docker image with Chromium pre-installed
├── docker-compose.yml       # Hardened container orchestration with security controls
├── .dockerignore            # Excludes build artifacts and dev files from Docker context
│
├── utils/
│   ├── parser.py            # EmailParser: decodes MIME payloads, subject, body text/HTML, and attachment content
│   ├── heuristics.py        # HeuristicsAnalyzer: detects display name mismatches, suspicious TLDs, and defangs URLs
│   └── features.py          # EmailFeatureExtractor: checks spoofing, authentication, attachments, and routing headers
│
├── models/
│   ├── classifier.py        # Compatibility wrapper: word/character TF-IDF + calibrated linear SVC
│   └── ensemble.py          # Keeps model probabilities separate from deterministic security rules
│
├── static/
│   ├── dashboard.js         # Frontend controller managing tabs, opt-in link tracing, rendering, and modal views
│   └── dashboard.css        # Styles for dark mode, visual threat rings, preview thumbnails, and lightboxes
│
├── templates/
│   └── dashboard.html       # Web dashboard markup, including annotated viewers, trace chains, and lightbox modals
│
└── data/
    ├── seed_dataset.json    # Pre-merged dataset containing labeled emails (Safe, Spam, Malicious)
    ├── ceas08_sample.csv    # Bundled CEAS_08 sample dataset
    ├── kuladeep_sample.csv  # Bundled Synthetic phishing dataset
    └── DATASETS.md          # Comprehensive instructions for downloading larger datasets (e.g., from Kaggle/HuggingFace)
```

---

## 🚀 How to Use Email Assessor

There are **four ways** to use this tool depending on your needs:

---

### 🐋 Option 1: Docker Container (Recommended — Most Secure)

The safest way to run Email Assessor, especially if you'll be analyzing real phishing emails and following suspicious links.

#### Prerequisites
- [**Docker Desktop**](https://www.docker.com/products/docker-desktop/) installed and running.

```powershell
# 1. Clone the repository
git clone https://github.com/alsoedgar/machine-learning-email-project.git
cd machine-learning-email-project

# 2. Build and launch (everything installs automatically on first run)
docker compose up --build -d

# 3. Open your browser to:
#    http://127.0.0.1:5000
```

> **First build takes 2–5 minutes** (downloading Chromium + dependencies). Subsequent starts are instant.

---

### ⚡ Option 2: Download the Pre-Built Executable (Easiest — No Python Required)

If you just want to use the app without installing anything:

* **Windows:**
  1. Go to the [**Releases**](../../releases) page of this repository.
  2. Download **`EmailAssessor.exe`** (Windows) from the latest release.
  3. Verify the source and compare the SHA-256 checksum when provided. Windows may flag unsigned builds.
  4. Follow the quick start above. Published releases may predate changes on a development branch.

* **macOS:**
  * The prebuilt `.exe` is a Windows binary and will not run natively on macOS. 
  * Mac users should use **Option 1 (Docker)** or **Option 3 (Source)**. A native package can also be built on macOS with PyInstaller; build time and compatibility depend on the local toolchain.

---

### 🌐 Option 3: Run the Web Dashboard from Source Code

If you want to run the full web app with all features from the source:

#### Prerequisites
- **Python 3.13** (tested) must be installed on your computer.

* **Windows (PowerShell):**
  ```powershell
  # 1. Clone/download the repo and open terminal in the project folder
  # 2. Create and activate a virtual environment
  python -m venv .venv
  .\.venv\Scripts\activate
  # 3. Install requirements
  pip install -r requirements.txt
  # 4. Install Playwright browser
  playwright install chromium
  # 5. Start the server
  python web_app.py
  ```

* **macOS / Linux (Bash/Zsh):**
  ```bash
  # 1. Clone/download the repo and open terminal in the project folder
  # 2. Create and activate a virtual environment
  python3 -m venv .venv
  source .venv/bin/activate
  # 3. Install requirements
  pip install -r requirements.txt
  # 4. Install Playwright browser
  playwright install chromium
  # 5. Start the server
  python3 web_app.py
  ```

The app opens an installed Playwright Chromium window or your default browser. It normally uses **[http://127.0.0.1:5000](http://127.0.0.1:5000)**; if that port is occupied, the status console prints and opens the safe loopback fallback port selected by the OS.

---

### 💻 Option 4: Use the Command-Line Interface (CLI)

If you prefer a terminal-based workflow, the CLI provides the same full analysis without a browser:

* **Windows:**
  ```powershell
  python cli.py -f "path/to/your/email.eml"
  ```
* **macOS / Linux:**
  ```bash
  python3 cli.py -f "path/to/your/email.eml"
  ```

The CLI outputs a color-coded security report with verdict, indicators, defanged links, and origin IP routing.

---

## ℹ️ Sender Origin Limitations

The Sender Origin tab extracts the oldest public IPv4 address visible in the message's `Received` headers. It does **not** call a geolocation or ISP API, so public addresses are labeled only as public-network addresses. Major providers such as Gmail commonly remove the sender's residential IP and expose only provider relay infrastructure. Treat this field as routing context, never proof of a sender's physical location or identity.

---

## 🏗️ Building the Executable Yourself

If you want to compile your own standalone application from source:

* **Windows:**
  ```powershell
  pip install pyinstaller
  pyinstaller EmailAssessor.spec
  ```
  The output will be `dist/EmailAssessor.exe`.

* **macOS:**
  ```bash
  pip install pyinstaller
  # Note the colon (:) separator instead of semicolon (;) for macOS data paths
  pyinstaller --noconfirm --onefile --windowed \
    --add-data "templates:templates" \
    --add-data "static:static" \
    --add-data "data/seed_dataset.json:data" \
    --icon="static/icon.png" \
    --name="EmailAssessor" \
    web_app.py
  ```
  The output will be a standalone Mac application at `dist/EmailAssessor.app`.

---

## 🤝 Sharing & Distributing Safely

Distribute only the executable or a clean archive of tracked source files. Exclude feedback, custom trust lists and legacy model files. The app rebuilds its in-memory model from the bundled seed and local corrections at startup. It ignores old joblib caches.

Packaged Windows builds keep mutable state under `%LOCALAPPDATA%\EmailAssessor`; remove that directory separately only when you intentionally want to erase that user's learned corrections and whitelist.

---

## ⚠️ Important Security Best Practices

### 1. Phishing via Visual Mimicry (Analyst Warning)
While the backend environment and browser processes are fully sandboxed, **your eyes are not**. If you open a suspicious link in Live Mode, a highly accurate spoof of a login page (e.g., a Microsoft 365 or Google sign-in form) can still be rendered in the screenshot. 
> [!WARNING]
> **Never type real user credentials** (passwords, 2FA codes, access tokens) into the interactive sandbox text field. Treat all loaded sites as malicious and inspect them visually only.

### 2. Enforcing Container Disposability
Precautionary lifecycles kill the browser threads, but if an advanced exploit successfully escapes Chromium to write artifacts to the container's temporary filesystem, these files can persist as long as the container runs.
> [!TIP]
> Periodically reset the container to a clean slate to destroy any persistent session changes. Run the following command in your terminal:
> ```powershell
> docker compose down --volumes && docker compose up -d --build
> ```

### 3. Standalone EXE Security Considerations
> [!CAUTION]
> The standalone EXE runs Playwright's Chromium **directly on your host OS** without container isolation. While the application-level sandboxing (SSRF protection, memory caps, permission stripping) is still fully active, a theoretical Chromium zero-day exploit could access files with your user's permissions. **If you regularly analyze real-world phishing campaigns, use Docker instead.**
