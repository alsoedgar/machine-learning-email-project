// DOM Elements
const emailInput = document.getElementById('emailInput');
const fileInput = document.getElementById('fileInput');
const uploadBtn = document.getElementById('uploadBtn');
const assessBtn = document.getElementById('assessBtn');

const scanPlaceholder = document.getElementById('scanPlaceholder');
const resultsCard = document.getElementById('resultsCard');

const scoreNumber = document.getElementById('scoreNumber');
const scoreCircle = document.getElementById('scoreCircle');
const resBadge = document.getElementById('resBadge');
const findingsList = document.getElementById('findingsList');
const forensicBody = document.getElementById('forensicBody');

const approveBtn = document.getElementById('approveBtn');
const spamBtn = document.getElementById('spamBtn');
const rejectBtn = document.getElementById('rejectBtn');

const tabAssess = document.getElementById('tabAssess');
const tabHistory = document.getElementById('tabHistory');
const tabSettings = document.getElementById('tabSettings');

const assessTabContent = document.getElementById('assessTabContent');
const historyTabContent = document.getElementById('historyTabContent');
const settingsTabContent = document.getElementById('settingsTabContent');
const historyTableBody = document.getElementById('historyTableBody');

const retrainBtn = document.getElementById('retrainBtn');
const resetStatsBtn = document.getElementById('resetStatsBtn');
const clearAllLogsBtn = document.getElementById('clearAllLogsBtn');
const darkModeToggle = document.getElementById('darkModeToggle');

const toast = document.getElementById('toast');
const toastMsg = document.getElementById('toastMsg');

const globalTooltip = document.getElementById('globalTooltip');

let toastTimeout = null;
function showToast(msg) {
    if (!toast || !toastMsg) return;
    toastMsg.textContent = msg;
    toast.classList.add('show');
    
    if (toastTimeout) clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => {
        toast.classList.remove('show');
    }, 2500);
}

// Whitelist elements
const whitelistInput = document.getElementById('whitelistInput');
const addWhitelistBtn = document.getElementById('addWhitelistBtn');
const whitelistList = document.getElementById('whitelistList');

let currentResult = null;
let activeAnalysisController = null;
let analysisGeneration = 0;

function readLocalCounter(key) {
    try {
        const value = Number.parseInt(localStorage.getItem(key) || '0', 10);
        return Number.isFinite(value) && value >= 0 ? value : 0;
    } catch (_) {
        return 0;
    }
}

function writeLocalValue(key, value) {
    try { localStorage.setItem(key, String(value)); } catch (_) {}
}

function readLocalValue(key) {
    try { return localStorage.getItem(key); } catch (_) { return null; }
}

// These counters are intentionally device-local; history and learning remain on disk.
let emailsScanned = readLocalCounter('emailsScanned');
let blockedThreats = readLocalCounter('blockedThreats');

// Dark theme initialization and preference memory
function initTheme() {
    const isDark = readLocalValue('darkMode') === 'enabled';
    if (isDark) {
        document.body.classList.add('dark-theme');
        darkModeToggle.checked = true;
    } else {
        document.body.classList.remove('dark-theme');
        darkModeToggle.checked = false;
    }
}
initTheme();

darkModeToggle.addEventListener('change', () => {
    if (darkModeToggle.checked) {
        document.body.classList.add('dark-theme');
        writeLocalValue('darkMode', 'enabled');
        showToast("Dark Mode enabled");
    } else {
        document.body.classList.remove('dark-theme');
        writeLocalValue('darkMode', 'disabled');
        showToast("Dark Mode disabled");
    }
});

// Load state without mutating history or learned feedback.
async function syncStateOnLoad() {
    updateStatsUI();
    loadWhitelist();
}
syncStateOnLoad();

function updateStatsUI() {
    document.getElementById('scannedCount').textContent = emailsScanned.toLocaleString();
    document.getElementById('blockedCount').textContent = blockedThreats.toLocaleString();
}

// XSS Prevention - Safe text escaping helper
function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;')
              .replace(/'/g, '&#039;');
}

// Tab Switching Logic (Controlled securely via CSS class toggles)
tabAssess.addEventListener('click', () => switchTab('assess'));
tabHistory.addEventListener('click', () => {
    switchTab('history');
    loadHistoryTable();
});
tabSettings.addEventListener('click', () => {
    switchTab('settings');
    loadWhitelist();
});

function switchTab(tabName) {
    tabAssess.classList.remove('active');
    tabHistory.classList.remove('active');
    tabSettings.classList.remove('active');
    
    assessTabContent.classList.add('tab-hidden');
    historyTabContent.classList.add('tab-hidden');
    settingsTabContent.classList.add('tab-hidden');

    const tabMap = {
        assess: [tabAssess, assessTabContent],
        history: [tabHistory, historyTabContent],
        settings: [tabSettings, settingsTabContent]
    };
    Object.entries(tabMap).forEach(([name, [button, panel]]) => {
        const selected = name === tabName;
        button.setAttribute('aria-selected', String(selected));
        panel.setAttribute('aria-hidden', String(!selected));
    });

    if (tabName === 'assess') {
        tabAssess.classList.add('active');
        assessTabContent.classList.remove('tab-hidden');
    } else if (tabName === 'history') {
        tabHistory.classList.add('active');
        historyTabContent.classList.remove('tab-hidden');
    } else if (tabName === 'settings') {
        tabSettings.classList.add('active');
        settingsTabContent.classList.remove('tab-hidden');
    }
}

// Analysis Results Sub-Tab Switching Logic
function switchResultsTab(tabName) {
    const panels = ['resultsForensics', 'resultsOrigin', 'resultsLinks'];
    
    // Deactivate all buttons
    document.getElementById('btnResTabForensics').classList.remove('active');
    document.getElementById('btnResTabOrigin').classList.remove('active');
    document.getElementById('btnResTabLinks').classList.remove('active');

    const resultButtons = [
        document.getElementById('btnResTabForensics'),
        document.getElementById('btnResTabOrigin'),
        document.getElementById('btnResTabLinks')
    ];
    resultButtons.forEach(button => button.setAttribute('aria-selected', 'false'));
    
    document.getElementById('btnResTabForensics').style.background = 'transparent';
    document.getElementById('btnResTabOrigin').style.background = 'transparent';
    document.getElementById('btnResTabLinks').style.background = 'transparent';
    
    document.getElementById('btnResTabForensics').style.fontWeight = '500';
    document.getElementById('btnResTabOrigin').style.fontWeight = '500';
    document.getElementById('btnResTabLinks').style.fontWeight = '500';
    
    document.getElementById('btnResTabForensics').style.color = 'var(--text-muted)';
    document.getElementById('btnResTabOrigin').style.color = 'var(--text-muted)';
    document.getElementById('btnResTabLinks').style.color = 'var(--text-muted)';

    // Hide all panels
    panels.forEach(id => {
        const el = document.getElementById(id);
        if (el) {
            el.style.display = 'none';
            el.setAttribute('aria-hidden', 'true');
        }
    });

    // Activate selected
    let btnId = 'btnResTabForensics';
    let panelId = 'resultsForensics';
    if (tabName === 'origin') {
        btnId = 'btnResTabOrigin';
        panelId = 'resultsOrigin';
    } else if (tabName === 'links') {
        btnId = 'btnResTabLinks';
        panelId = 'resultsLinks';
    }

    const btn = document.getElementById(btnId);
    if (btn) {
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        btn.style.background = 'var(--card-bg)';
        btn.style.fontWeight = '600';
        btn.style.color = 'var(--text-main)';
    }

    const panel = document.getElementById(panelId);
    if (panel) {
        panel.style.display = 'block';
        panel.setAttribute('aria-hidden', 'false');
    }
}

document.getElementById('btnResTabForensics').addEventListener('click', () => switchResultsTab('forensics'));
document.getElementById('btnResTabOrigin').addEventListener('click', () => switchResultsTab('origin'));
document.getElementById('btnResTabLinks').addEventListener('click', () => switchResultsTab('links'));

const clearBtn = document.getElementById('clearBtn');
const sampleBtn = document.getElementById('sampleBtn');
const inputHint = document.getElementById('inputHint');
const maxEmailBytes = 10 * 1024 * 1024;
let fileGeneration = 0;

function resetReview(filename = '') {
    fileGeneration++;
    analysisGeneration++;
    activeAnalysisController?.abort();
    currentResult = null;
    for (const id of ['resultsCard', 'techIndicatorsCard', 'forensicCard']) {
        document.getElementById(id).style.display = 'none';
    }
    scanPlaceholder.style.display = 'flex';
    const ready = Boolean(emailInput.value.trim());
    assessBtn.disabled = !ready;
    assessBtn.removeAttribute('aria-busy');
    assessBtn.textContent = 'Check email';
    clearBtn.disabled = !emailInput.value;
    sampleBtn.hidden = Boolean(emailInput.value);
    inputHint.textContent = filename || (ready
        ? emailInput.value.length.toLocaleString() + ' characters'
        : 'One file up to 10 MB');
}

emailInput.addEventListener('input', () => resetReview());
emailInput.addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        assessBtn.click();
    }
});
clearBtn.addEventListener('click', () => {
    emailInput.value = '';
    resetReview();
    emailInput.focus();
});
sampleBtn.addEventListener('click', () => {
    emailInput.value = 'From: Account desk <alerts@example.org>\nSubject: Action required\nContent-Type: text/html\n\n<p>Verify your account immediately.</p>\n<a href="https://example.net/signin">https://example.org</a>';
    resetReview('Example · disguised link');
    assessBtn.focus();
});

async function loadEmailFile(files) {
    const generation = ++fileGeneration;
    if (files.length !== 1 || !/\.(eml|txt)$/i.test(files[0].name)) {
        return showToast('Choose one .eml or .txt file.');
    }
    const file = files[0];
    if (file.size > maxEmailBytes) return showToast('Choose a file up to 10 MB.');
    try {
        const content = await file.text();
        if (generation !== fileGeneration) return;
        if (!content.trim()) return showToast('That file is empty.');
        emailInput.value = content;
        resetReview(file.name);
        assessBtn.focus();
    } catch {
        showToast('Could not read that file.');
    }
}
uploadBtn.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => {
    if (fileInput.files.length) loadEmailFile(fileInput.files);
    fileInput.value = '';
});
emailInput.addEventListener('dragover', event => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    emailInput.classList.add('dragging');
});
emailInput.addEventListener('dragleave', () => emailInput.classList.remove('dragging'));
emailInput.addEventListener('drop', event => {
    emailInput.classList.remove('dragging');
    if (!event.dataTransfer.files.length) return;
    event.preventDefault();
    loadEmailFile(event.dataTransfer.files);
});
assessBtn.addEventListener('click', () => {
    if (new Blob([emailInput.value]).size > maxEmailBytes) {
        return showToast('The message exceeds 10 MB.');
    }
    analyzeEmailText(emailInput.value, true);
});
resetReview();

async function analyzeEmailText(rawContent, incrementStats = true) {
    if (activeAnalysisController) activeAnalysisController.abort();
    activeAnalysisController = new AbortController();
    const generation = ++analysisGeneration;
    assessBtn.textContent = "Scanning...";
    assessBtn.disabled = true;
    assessBtn.setAttribute('aria-busy', 'true');

    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email_content: rawContent }),
            signal: activeAnalysisController.signal
        });

        const result = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(result.error || "Analysis failed");
        if (generation !== analysisGeneration) return;
        
        if (incrementStats) {
            emailsScanned++;
            writeLocalValue('emailsScanned', emailsScanned);
            if (result.assessment === "POTENTIAL PHISHING") {
                blockedThreats++;
                writeLocalValue('blockedThreats', blockedThreats);
            }
            updateStatsUI();
        }

        displayForensics(result);
        
        resultsCard.focus({ preventScroll: true });
        resultsCard.scrollIntoView({ block: 'start' });
    } catch (err) {
        if (err.name !== 'AbortError') showToast(err.message);
    } finally {
        if (generation === analysisGeneration) {
            assessBtn.textContent = "Check email";
            assessBtn.disabled = false;
            assessBtn.removeAttribute('aria-busy');
        }
    }
}

// Dynamic Forensic Summary generator
function generateForensicSummary(result) {
    if (result.assessment === "SAFE") {
        return "No high-confidence compromise indicators were identified. The local TF-IDF text model and metadata checks currently assess this message as likely safe; verify unusual requests through a trusted channel.";
    }
    
    let summaryParts = [];
    if (result.heuristics.flags.domain_mismatch) {
        summaryParts.push("a sender domain mismatch");
    }
    if (result.heuristics.flags.suspicious_tld) {
        summaryParts.push("highly suspicious top-level domains (TLDs) in hyperlinks");
    }
    if (result.heuristics.flags.display_text_mismatch) {
        summaryParts.push("links disguised using mismatched anchor text");
    }
    if (result.heuristics.flags.urgency_detected) {
        summaryParts.push("urgent action cues in the text");
    }
    if (result.ml.prediction === "Malicious") {
        summaryParts.push(`ML text classification (confidence: ${Math.round(result.ml.confidence * 100)}%)`);
    }
    
    let summaryText = "This email is flagged as a potential phishing threat due to: ";
    if (summaryParts.length > 0) {
        summaryText += summaryParts.join(", ") + ".";
    } else {
        summaryText += "multiple heuristic threat markers.";
    }
    
    return summaryText;
}

// Basic Markdown parser for structured forensic reports
function formatMarkdown(text) {
    if (!text) return '';
    
    // Escape email-derived content first, then add only the tiny markup allowlist.
    let html = escapeHtml(String(text)).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    
    // Render Headings (### Title)
    html = html.replace(/^###[ \t]+(.*?)$/gm, '<h4>$1</h4>');
    
    // Render Bullet Points (- Item)
    html = html.replace(/^-[ \t]+(.*?)$/gm, '<li>$1</li>');
    
    // Render Bold (**Text**)
    html = html.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    
    // Render inline code (`code`)
    html = html.replace(/`(.*?)`/g, '<code>$1</code>');
    
    // Render double carriage breaks to vertical spaces
    html = html.replace(/\n\n/g, '<div style="height: 0.5rem;"></div>');
    
    // Render single carriage breaks to line breaks
    html = html.replace(/\n/g, '<br>');
    
    return html;
}

// Display Forensics
function displayForensics(result) {
    currentResult = result;
    const reviewInteractive = document.getElementById('reviewInteractive');
    const reviewStatus = document.getElementById('reviewStatus');
    if (reviewInteractive && reviewStatus) {
        reviewInteractive.style.display = 'block';
        reviewStatus.style.display = 'none';
    }
    scanPlaceholder.style.display = 'none';
    resultsCard.style.display = 'flex';
    document.getElementById('techIndicatorsCard').style.display = 'block';
    document.getElementById('forensicCard').style.display = 'flex';

    const riskScore = Math.max(0, Math.min(1, Number(result.risk_score ?? result.ml.score ?? 0)));
    const riskIndex = Math.round(riskScore * 100);
    
    scoreNumber.textContent = riskIndex;
    const safetyGauge = document.getElementById('safetyGauge');
    if (safetyGauge) {
        safetyGauge.setAttribute('aria-label', `Risk index: ${riskIndex} out of 100`);
    }
    
    const circumference = 251.2;
    const offset = circumference - (riskIndex / 100) * circumference;
    scoreCircle.style.strokeDashoffset = offset;

    // Gauge Colors & Verdict Badge
    if (result.assessment === "POTENTIAL PHISHING") {
        scoreCircle.style.stroke = "var(--threat-color)";
        resBadge.className = "result-badge";
        resBadge.style.backgroundColor = "var(--threat-bg)";
        resBadge.style.color = "var(--threat-color)";
        resBadge.textContent = "POTENTIAL PHISHING";
    } else if (result.assessment === "SPAM DETECTED") {
        scoreCircle.style.stroke = "var(--warning-color)";
        resBadge.className = "result-badge";
        resBadge.style.backgroundColor = "var(--warning-bg)";
        resBadge.style.color = "var(--warning-color)";
        resBadge.textContent = "SPAM DETECTED";
    } else {
        scoreCircle.style.stroke = "var(--safe-color)";
        resBadge.className = "result-badge";
        resBadge.style.backgroundColor = "var(--safe-bg)";
        resBadge.style.color = "var(--safe-color)";
        resBadge.textContent = "LIKELY SAFE";
    }

    document.getElementById('nextAction').textContent =
        result.assessment === 'POTENTIAL PHISHING'
            ? 'Avoid links and attachments. Contact the sender using a number or address you already trust.'
            : result.assessment === 'SPAM DETECTED'
                ? 'If you did not request this message, mark it as spam in your inbox.'
                : 'Verify unexpected requests independently, especially requests for money or passwords.';

    // Security Findings List
    findingsList.innerHTML = '';
    
    const senderItem = document.createElement('div');
    senderItem.className = 'finding-item';
    const isMismatch = result.heuristics.flags.domain_mismatch;
    const hasLinks = result.heuristics.defanged_links.length > 0;
    const senderFinding = !result.heuristics.sender_domain
        ? 'Sender unavailable. Open the original .eml file to check it.'
        : isMismatch
        ? 'Sender domain mismatch with links!'
        : (hasLinks
            ? 'No sender/link mismatch detected.'
            : 'No destination links were available for sender-domain comparison.');
    senderItem.innerHTML = `
        <span class="finding-icon">${isMismatch ? '🔴' : (hasLinks && result.heuristics.sender_domain ? '🟢' : '⚪')}</span>
        <div>
            <span class="finding-title">Check sender address</span>
            <div class="finding-text">${escapeHtml(senderFinding)}</div>
        </div>
    `;
    findingsList.appendChild(senderItem);

    const fakeDomainItem = document.createElement('div');
    fakeDomainItem.className = 'finding-item';
    const hasFake = result.heuristics.flags.fake_domain_detected;
    fakeDomainItem.innerHTML = `
        <span class="finding-icon">${hasFake ? '🔴' : '🟢'}</span>
        <div>
            <span class="finding-title">Domain lookalikes</span>
            <div class="finding-text">${escapeHtml(hasFake ? 'Possible brand impersonation detected.' : 'No known brand lookalike detected.')}</div>
        </div>
    `;
    findingsList.appendChild(fakeDomainItem);

    const linkItem = document.createElement('div');
    linkItem.className = 'finding-item';
    let linkText = 'No hyperlinks found in body.';
    let linkIcon = '🟢';
    if (hasLinks) {
        if (result.heuristics.flags.suspicious_tld || result.heuristics.flags.display_text_mismatch) {
            linkIcon = '🔴';
            linkText = 'Suspicious links or domain disguises detected!';
        } else {
            linkIcon = '🟡';
            linkText = `Extracted ${result.heuristics.defanged_links.length} defanged links.`;
        }
    }
    linkItem.innerHTML = `
        <span class="finding-icon">${linkIcon}</span>
        <div>
            <span class="finding-title">Hyperlinks Inspector</span>
            <div class="finding-text">${escapeHtml(linkText)}</div>
        </div>
    `;
    findingsList.appendChild(linkItem);

    if (result.reasons && result.reasons.length > 0) {
        result.reasons.forEach(reason => {
            const item = document.createElement('div');
            item.className = 'finding-item';
            item.innerHTML = `
                <span class="finding-icon">🟡</span>
                <div>
                    <span class="finding-title">Threat Indicator</span>
                    <div class="finding-text">${escapeHtml(reason)}</div>
                </div>
            `;
            findingsList.appendChild(item);
        });
    }

    // Populate IoC Box (Forensic Summary)
    const iocBox = document.getElementById('iocBox');
    const iocSummary = document.getElementById('iocSummary');
    
    // Generate personalized summary
    iocSummary.innerHTML = formatMarkdown(result.summary || generateForensicSummary(result));

    // Reset results tab view to Forensics on new analysis
    switchResultsTab('forensics');

    // Populate Sender & Routing Origin Details
    if (result.origin) {
        document.getElementById('originIP').textContent = result.origin.ip || 'Unknown';
            document.getElementById('originLocation').textContent = result.origin.location || 'Unknown';
            document.getElementById('originISP').textContent = result.origin.isp || 'Unknown ISP';
            
            const vpnEl = document.getElementById('originVPN');
            if (!result.origin.vpn_checked) {
                vpnEl.textContent = 'Not checked';
                vpnEl.style.color = 'var(--text-muted)';
            } else if (result.origin.is_vpn) {
                vpnEl.textContent = 'Yes (VPN/Proxy Detected)';
                vpnEl.style.color = 'var(--threat-color)';
            } else {
                vpnEl.textContent = 'No';
                vpnEl.style.color = 'var(--text-main)';
            }
            
            const hostingEl = document.getElementById('originHosting');
            if (!result.origin.hosting_checked) {
                hostingEl.textContent = 'Not checked';
                hostingEl.style.color = 'var(--text-muted)';
            } else if (result.origin.is_hosting) {
                hostingEl.textContent = 'Yes (Hosting Server)';
                hostingEl.style.color = 'var(--warning-color)';
            } else {
                hostingEl.textContent = 'No';
                hostingEl.style.color = 'var(--text-main)';
            }
            
            const wlStatusEl = document.getElementById('whitelistStatus');
            if (result.heuristics && result.heuristics.is_whitelisted) {
                wlStatusEl.textContent = 'Whitelisted';
                wlStatusEl.style.color = 'var(--safe-color)';
            } else {
                wlStatusEl.textContent = 'Not Whitelisted';
                wlStatusEl.style.color = 'var(--text-muted)';
            }
            
            const originWarningEl = document.getElementById('originWarning');
            const hasBrandMismatch = result.metadata_features && result.metadata_features.display_brand_mismatch > 0;
             
            if (hasBrandMismatch) {
                originWarningEl.style.display = 'block';
                originWarningEl.style.backgroundColor = 'var(--warning-bg)';
                originWarningEl.style.color = 'var(--warning-color)';
                originWarningEl.style.border = '1px solid rgba(221, 107, 32, 0.2)';
                originWarningEl.textContent = '⚠️ SUSPICIOUS: Brand spoofing domain mismatch';
            } else if (result.origin.ip && !String(result.origin.ip).startsWith('Unknown')) {
                originWarningEl.style.display = 'block';
                originWarningEl.style.backgroundColor = 'var(--primary-light)';
                originWarningEl.style.color = 'var(--primary)';
                originWarningEl.style.border = '1px solid var(--border-light)';
                originWarningEl.textContent = 'Routing header only: no geographic, VPN, hosting, or ISP lookup was performed.';
            } else {
                originWarningEl.style.display = 'none';
            }
    }

    // Populate defanged links with interactive live preview buttons
    const iocLinksList = document.getElementById('iocLinksList');
    iocLinksList.innerHTML = '';
    const defangedUrls = result.heuristics.defanged_links || [];
    if (defangedUrls.length === 0) {
        iocLinksList.innerHTML = '<span style="color: var(--text-muted); font-style: italic;">No links detected.</span>';
    } else {
        defangedUrls.forEach(l => {
            const div = document.createElement('div');
            div.style.padding = '0.5rem 0';
            div.style.borderBottom = '1px solid var(--border-light)';
            div.style.display = 'flex';
            div.style.flexDirection = 'column';
            div.style.gap = '0.35rem';
            
            const linkSpan = document.createElement('span');
            linkSpan.textContent = l.defanged;
            linkSpan.style.wordBreak = 'break-all';
            linkSpan.style.fontSize = '0.75rem';
            linkSpan.style.fontFamily = 'monospace';
            linkSpan.style.color = 'var(--text-main)';
            div.appendChild(linkSpan);
            
            const btnContainer = document.createElement('div');
            btnContainer.style.display = 'flex';
            btnContainer.style.justifyContent = 'flex-start';
            btnContainer.style.gap = '0.5rem';
            
            const previewBtn = document.createElement('button');
            previewBtn.className = 'btn-preview-link';
            previewBtn.style.margin = '0';
            previewBtn.style.padding = '0.3rem 0.6rem';
            previewBtn.style.fontSize = '0.7rem';
            previewBtn.innerHTML = `
                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 0.2rem;">
                    <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                    <circle cx="9" cy="9" r="2"/>
                    <path d="M21 15l-3.08-3.08a2 2 0 0 0-2.83 0L12 15l-4-4-5 5"/>
                </svg>
                Preview URL Sandbox
            `;
            previewBtn.addEventListener('click', () => {
                openScreenshotSandbox(l.original);
            });
            btnContainer.appendChild(previewBtn);

            const traceBtn = document.createElement('button');
            traceBtn.className = 'btn-preview-link';
            traceBtn.style.margin = '0';
            traceBtn.style.padding = '0.3rem 0.6rem';
            traceBtn.style.fontSize = '0.7rem';
            traceBtn.innerHTML = `
                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="margin-right: 0.2rem;">
                    <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                    <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
                </svg>
                Trace redirects
            `;
            traceBtn.addEventListener('click', () => {
                openLinkTraceSandbox(l.original);
            });
            btnContainer.appendChild(traceBtn);

            div.appendChild(btnContainer);
            iocLinksList.appendChild(div);
        });
    }

    // Populate attachment hashes
    const iocHashesList = document.getElementById('iocHashesList');
    const iocAttachmentsGroup = document.getElementById('iocAttachmentsGroup');
    iocHashesList.innerHTML = '';
    const attachments = result.attachments || result.metadata.attachments || [];
    if (attachments.length === 0) {
        iocAttachmentsGroup.style.display = 'none';
    } else {
        iocAttachmentsGroup.style.display = 'block';
        attachments.forEach(att => {
            const div = document.createElement('div');
            div.style.padding = '0.35rem 0';
            div.style.borderBottom = '1px solid var(--border-light)';
            div.style.display = 'flex';
            div.style.flexDirection = 'column';
            div.style.gap = '0.2rem';
            
            const fileSpan = document.createElement('span');
            fileSpan.style.fontWeight = '600';
            fileSpan.style.fontSize = '0.78rem';
            fileSpan.style.color = 'var(--text-main)';
            fileSpan.textContent = att.filename;
            
            const shaSpan = document.createElement('span');
            shaSpan.style.fontFamily = "'JetBrains Mono', monospace";
            shaSpan.style.fontSize = '0.7rem';
            shaSpan.style.color = 'var(--text-muted)';
            shaSpan.style.wordBreak = 'break-all';
            shaSpan.textContent = `SHA-256: ${att.sha256}`;
            
            div.appendChild(fileSpan);
            div.appendChild(shaSpan);
            iocHashesList.appendChild(div);
        });
    }

    iocBox.style.display = 'flex';

    // Populate Similarity Box (Cross-Log Threat Referencer Correlation Warnings)
    const similarityBox = document.getElementById('similarityBox');
    const similarityList = document.getElementById('similarityList');
    
    const similarities = result.similarities || [];
    similarityList.innerHTML = '';
    if (similarities.length === 0) {
        similarityBox.style.display = 'none';
    } else {
        similarityBox.classList.add('has-matches');
        similarities.forEach(sim => {
            const item = document.createElement('div');
            item.className = 'similarity-item';
            item.innerHTML = `
                <span style="color: var(--threat-color); font-weight: bold; margin-top: 0.1rem;">⚠️</span>
                <div>
                    <span style="font-weight: 600; font-size: 0.72rem; text-transform: uppercase; color: var(--text-muted); display: block;">${escapeHtml(sim.type)} MATCH</span>
                    <span style="font-size: 0.78rem; line-height: 1.4; color: var(--text-main); display: block; margin-top: 0.05rem;">${escapeHtml(sim.message)}</span>
                </div>
            `;
            similarityList.appendChild(item);
        });
        similarityBox.style.display = 'flex';
    }

    // Populate Email Headers Display Panel (with lag-prevention for massive recipient/sender lists)
    document.getElementById('headerSubject').textContent = result.metadata.subject || '(No Subject)';
    document.getElementById('headerDate').textContent = result.metadata.date || '(No Date)';

    const formatHeaderCollapsible = (elemId, rawText) => {
        const elem = document.getElementById(elemId);
        elem.innerHTML = ''; // Clear previous content
        if (!rawText) {
            elem.textContent = '(None)';
            return;
        }

        // Clean any double escapes or parsing anomalies
        const cleanedText = rawText.replace(/\s+/g, ' ').trim();

        if (cleanedText.length <= 160) {
            elem.textContent = cleanedText;
            return;
        }

        // Create collapsed state
        const visibleSpan = document.createElement('span');
        visibleSpan.textContent = cleanedText.slice(0, 150) + '... ';
        
        const fullSpan = document.createElement('span');
        fullSpan.textContent = cleanedText;
        fullSpan.style.display = 'none';

        const toggleBtn = document.createElement('a');
        toggleBtn.href = '#';
        toggleBtn.textContent = `[Expand list: ${cleanedText.split(',').length} addresses]`;
        toggleBtn.style.fontSize = '0.72rem';
        toggleBtn.style.color = 'var(--primary)';
        toggleBtn.style.marginLeft = '0.5rem';
        toggleBtn.style.textDecoration = 'none';
        toggleBtn.style.fontWeight = '600';
        toggleBtn.style.cursor = 'pointer';

        toggleBtn.addEventListener('click', (e) => {
            e.preventDefault();
            if (fullSpan.style.display === 'none') {
                fullSpan.style.display = 'inline';
                visibleSpan.style.display = 'none';
                toggleBtn.textContent = '[Collapse list]';
            } else {
                fullSpan.style.display = 'none';
                visibleSpan.style.display = 'inline';
                toggleBtn.textContent = `[Expand list: ${cleanedText.split(',').length} addresses]`;
            }
        });

        elem.appendChild(visibleSpan);
        elem.appendChild(fullSpan);
        elem.appendChild(toggleBtn);
    };

    formatHeaderCollapsible('headerFrom', result.metadata.from);
    formatHeaderCollapsible('headerTo', result.metadata.to);

    // Highlight and Annotate Email Body
    const fullBody = result.metadata.body_text || result.metadata.body_html || '';
    forensicBody.innerHTML = annotateText(fullBody, result);
    
    setupTooltipListeners();
}

// JS Text Highlighter and Annotator
function annotateText(text, result) {
    if (!text) return "(Empty Body)";
    
    // Performance optimization: Truncate display annotation for extremely long emails to prevent UI freeze
    const maxRenderLength = 10000;
    let isTruncated = false;
    let workingText = text;
    if (text.length > maxRenderLength) {
        workingText = text.slice(0, maxRenderLength);
        isTruncated = true;
    }
    
    const annotations = [];
    const links = result.heuristics.defanged_links || [];
    links.forEach(l => {
        const originalUrl = String(l.original || '');
        if (!originalUrl) return;
        const defangedUrl = l.defanged;
        let annotation = `Defanged URL: ${defangedUrl}`;
        if (l.anchor) {
            annotation += ` | Display text: "${l.anchor}"`;
        }

        let start = 0;
        while ((start = workingText.indexOf(originalUrl, start)) !== -1) {
            annotations.push({
                start,
                end: start + originalUrl.length,
                priority: 0,
                className: 'suspicious-highlight high-risk',
                annotation,
            });
            start += originalUrl.length;
        }
    });

    const urgencyPhrases = [
        "urgent", "action required", "immediate", "suspended", "suspicious activity",
        "security alert", "verify your account", "unauthorized login", "reset your password",
        "password reset", "account verification", "update billing", "immediate action",
        "verify credentials", "confirm identity", "failure to verify", "final notice"
    ];
    
    urgencyPhrases.forEach(kw => {
        const escapedKeyword = kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const regex = new RegExp(`\\b${escapedKeyword}\\b`, 'gi');
        let match;
        while ((match = regex.exec(workingText)) !== null) {
            annotations.push({
                start: match.index,
                end: match.index + match[0].length,
                priority: 1,
                className: 'suspicious-highlight',
                annotation: `Urgency indicator: '${match[0]}'`,
            });
        }
    });

    annotations.sort((a, b) =>
        a.start - b.start || a.priority - b.priority || (b.end - b.start) - (a.end - a.start)
    );

    let cursor = 0;
    let escaped = '';
    annotations.forEach(item => {
        if (item.start < cursor) return;
        escaped += escapeHtml(workingText.slice(cursor, item.start));
        const label = escapeHtml(item.annotation);
        escaped += `<span class="${item.className}" tabindex="0" role="button" ` +
            `data-annotation="${label}" aria-label="${label}">` +
            `${escapeHtml(workingText.slice(item.start, item.end))}</span>`;
        cursor = item.end;
    });
    escaped += escapeHtml(workingText.slice(cursor));

    if (isTruncated) {
        escaped += `\n\n<div style="padding: 0.5rem; background: var(--warning-bg); color: var(--warning-color); border-radius: 4px; font-size: 0.72rem; font-weight: 600; text-align: center; border: 1px dashed var(--warning-color);">[Display truncated to first 10,000 characters to prevent browser lag]</div>`;
    }

    return escaped;
}

// Absolute global tooltip mouse tracking logic
function setupTooltipListeners() {
    const highlights = forensicBody.querySelectorAll('.suspicious-highlight');

    const positionTooltip = (el) => {
        const rect = el.getBoundingClientRect();
        const left = Math.max(8, Math.min(
            window.scrollX + rect.left + rect.width / 2 - globalTooltip.offsetWidth / 2,
            window.scrollX + document.documentElement.clientWidth - globalTooltip.offsetWidth - 8
        ));
        const top = Math.max(
            window.scrollY + 8,
            window.scrollY + rect.top - globalTooltip.offsetHeight - 10
        );
        globalTooltip.style.left = `${left}px`;
        globalTooltip.style.top = `${top}px`;
    };
    const showAnnotation = (el) => {
        globalTooltip.textContent = el.getAttribute('data-annotation');
        globalTooltip.style.display = 'block';
        positionTooltip(el);
    };
    const hideAnnotation = () => {
        globalTooltip.style.display = 'none';
    };

    highlights.forEach(el => {
        if (el.dataset.annotationBound) return;
        el.dataset.annotationBound = 'true';
        el.addEventListener('mouseenter', () => showAnnotation(el));
        
        el.addEventListener('mousemove', (e) => {
            const tooltipHeight = globalTooltip.offsetHeight;
            const tooltipWidth = globalTooltip.offsetWidth;
            globalTooltip.style.top = (e.pageY - tooltipHeight - 12) + 'px';
            globalTooltip.style.left = Math.max(8, e.pageX - tooltipWidth / 2) + 'px';
        });
        el.addEventListener('mouseleave', hideAnnotation);
        el.addEventListener('focus', () => showAnnotation(el));
        el.addEventListener('blur', hideAnnotation);
        el.addEventListener('click', (e) => {
            e.stopPropagation();
            el.focus();
            showAnnotation(el);
        });
        el.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                showAnnotation(el);
            } else if (e.key === 'Escape') {
                hideAnnotation();
                el.blur();
            }
        });
    });

    if (!globalTooltip.dataset.dismissBound) {
        document.addEventListener('pointerdown', (e) => {
            if (!e.target.closest('.suspicious-highlight')) hideAnnotation();
        });
        globalTooltip.dataset.dismissBound = 'true';
    }
}

// Approve / Reject / Spam Verdict Actions
approveBtn.addEventListener('click', () => submitVerdict('Safe'));
spamBtn.addEventListener('click', () => submitVerdict('Spam'));
rejectBtn.addEventListener('click', () => submitVerdict('Malicious'));

async function submitVerdict(verdict) {
    if (!currentResult) return;
    const submittedResult = currentResult;
    const submittedGeneration = analysisGeneration;

    // Show feedback status banner immediately
    const reviewInteractive = document.getElementById('reviewInteractive');
    const reviewStatus = document.getElementById('reviewStatus');
    if (reviewInteractive && reviewStatus) {
        reviewInteractive.style.display = 'none';
        reviewStatus.style.display = 'block';
        if (verdict === 'Safe') {
            reviewStatus.style.backgroundColor = 'var(--safe-bg)';
            reviewStatus.style.color = 'var(--safe-color)';
            reviewStatus.style.border = '1px solid var(--safe-color)';
            reviewStatus.textContent = '✅ Email Approved (Safe)';
        } else if (verdict === 'Spam') {
            reviewStatus.style.backgroundColor = 'var(--warning-bg)';
            reviewStatus.style.color = 'var(--warning-color)';
            reviewStatus.style.border = '1px solid var(--warning-color)';
            reviewStatus.textContent = '⚠️ Email Flagged as Spam';
        } else {
            reviewStatus.style.backgroundColor = 'var(--threat-bg)';
            reviewStatus.style.color = 'var(--threat-color)';
            reviewStatus.style.border = '1px solid var(--threat-color)';
            reviewStatus.textContent = '❌ Email Rejected (Malicious)';
        }
    }

    const assessmentLabel = submittedResult.assessment === 'POTENTIAL PHISHING'
        ? 'Malicious'
        : (submittedResult.assessment === 'SPAM DETECTED' ? 'Spam' : 'Safe');
    const assessmentConfidence = submittedResult.assessment_basis === 'security_rules'
        ? (assessmentLabel === 'Safe'
            ? 1 - Number(submittedResult.risk_score || 0)
            : Number(submittedResult.risk_score || 0))
        : Number(submittedResult.ml.probabilities?.[assessmentLabel] ?? submittedResult.ml.confidence);

    const payload = {
        metadata: {
            subject: submittedResult.metadata.subject,
            from: submittedResult.metadata.from,
            body_text: submittedResult.metadata.analysis_text || submittedResult.metadata.body_text,
            defanged_links: submittedResult.heuristics.defanged_links,
            attachments: submittedResult.attachments
        },
        prediction: assessmentLabel,
        confidence: Math.max(0, Math.min(1, assessmentConfidence)),
        verdict: verdict
    };

    try {
        const response = await fetch('/api/feedback', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!response.ok) throw new Error("Feedback submission failed");
        const res = await response.json();

        if (res.logged) {
            if (res.retrained) {
                showToast("Mismatch logged. Classifier retrained successfully!");
            } else {
                showToast("Discrepancy logged to feedback_log.csv");
            }
        } else {
            showToast("Verdict matches the assessment; no retraining was needed.");
        }

        setTimeout(() => {
            if (currentResult !== submittedResult || analysisGeneration !== submittedGeneration) return;
            emailInput.value = '';
            resetReview();
            // Restore interactive buttons
            if (reviewInteractive && reviewStatus) {
                reviewInteractive.style.display = 'block';
                reviewStatus.style.display = 'none';
            }
        }, 2200);

    } catch (err) {
        showToast(err.message);
        // Re-enable interactive layout on error
        if (reviewInteractive && reviewStatus) {
            reviewInteractive.style.display = 'block';
            reviewStatus.style.display = 'none';
        }
    }
}

// Settings actions
retrainBtn.addEventListener('click', async () => {
    retrainBtn.disabled = true;
    retrainBtn.textContent = "Retraining Model...";
    try {
        const response = await fetch('/api/retrain', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: '{}'
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok || !data.retrained) throw new Error(data.error || 'Retraining failed');
        showToast("Classifier weights successfully updated from local log.");
    } catch (e) {
        showToast("Retraining failed.");
    } finally {
        retrainBtn.disabled = false;
        retrainBtn.textContent = "Retrain Model Now";
    }
});

resetStatsBtn.addEventListener('click', () => {
    emailsScanned = 0;
    blockedThreats = 0;
    writeLocalValue('emailsScanned', 0);
    writeLocalValue('blockedThreats', 0);
    updateStatsUI();
    showToast("This device's scanned stats were cleared.");
});

// Clear All Logs link handler
clearAllLogsBtn.addEventListener('click', async () => {
    if (confirm("Clear all feedback history and reset the classifier to its bundled training data?")) {
        try {
            const response = await fetch('/api/clear_history', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '{}'
            });
            if (!response.ok) throw new Error();
            showToast("Feedback history cleared and model reset.");
            loadHistoryTable();
        } catch (e) {
            showToast("Clear logs failed.");
        }
    }
});

// Load History Table
async function loadHistoryTable() {
    historyTableBody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">Loading logs...</td></tr>';
    try {
        const response = await fetch('/api/history');
        if (!response.ok) throw new Error();
        const logs = await response.json();
        
        historyTableBody.innerHTML = '';
        if (logs.length === 0) {
            historyTableBody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted);">No mismatch logs found.</td></tr>';
            return;
        }
        
        logs.forEach(log => {
            const tr = document.createElement('tr');
            
            // Format timestamp
            let dateStr = "N/A";
            if (log.timestamp) {
                try {
                    const d = new Date(log.timestamp);
                    dateStr = d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + 
                              d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                } catch (e) {
                    dateStr = log.timestamp;
                }
            }

            const tdDate = document.createElement('td');
            tdDate.textContent = dateStr;
            tdDate.title = log.timestamp;
            tdDate.style.whiteSpace = 'nowrap';
            tdDate.style.fontSize = '0.75rem';
            tdDate.style.color = 'var(--text-muted)';

            const tdSender = document.createElement('td');
            tdSender.textContent = log.from || "(No Sender)";
            tdSender.style.fontSize = '0.8rem';
            tdSender.style.maxWidth = '250px';
            tdSender.style.wordBreak = 'break-word';
            tdSender.style.whiteSpace = 'normal';
            tdSender.title = log.from;

            const tdSubj = document.createElement('td');
            tdSubj.textContent = log.subject || "(No Subject)";
            tdSubj.style.maxWidth = '300px';
            tdSubj.style.wordBreak = 'break-word';
            tdSubj.style.whiteSpace = 'normal';
            tdSubj.title = log.subject;

            // Indicators summary
            const tdIndicators = document.createElement('td');
            const linksCount = log.defanged_links ? log.defanged_links.length : 0;
            const attsCount = log.attachments ? log.attachments.length : 0;
            
            let indicatorsHtml = "";
            if (linksCount > 0) {
                indicatorsHtml += `<span class="indicator-chip" style="background: var(--primary-light); color: var(--primary); padding: 0.15rem 0.4rem; border-radius: 4px; font-weight: 600; font-size: 0.7rem; margin-right: 0.25rem; white-space: nowrap;">🔗 ${linksCount} link${linksCount > 1 ? 's' : ''}</span>`;
            }
            if (attsCount > 0) {
                indicatorsHtml += `<span class="indicator-chip" style="background: var(--warning-bg); color: var(--warning-color); padding: 0.15rem 0.4rem; border-radius: 4px; font-weight: 600; font-size: 0.7rem; white-space: nowrap;">📎 ${attsCount} file${attsCount > 1 ? 's' : ''}</span>`;
            }
            if (indicatorsHtml === "") {
                indicatorsHtml = '<span style="color: var(--text-muted); font-size: 0.75rem;">None</span>';
            }
            
            tdIndicators.innerHTML = indicatorsHtml;
            tdIndicators.style.fontSize = '0.75rem';
            
            let iocTooltip = "";
            if (linksCount > 0) {
                iocTooltip += "URLs:\n" + log.defanged_links.map(l => "- " + l.defanged).join("\n");
            }
            if (attsCount > 0) {
                if (iocTooltip) iocTooltip += "\n\n";
                iocTooltip += "Attachments:\n" + log.attachments.map(a => {
                    const name = a.filename || a.filename_hash || 'attachment';
                    const hash = String(a.sha256 || '').substring(0, 12);
                    return `- ${name}${hash ? ` (SHA-256: ${hash}...)` : ''}`;
                }).join("\n");
            }
            if (iocTooltip) {
                tdIndicators.title = iocTooltip;
                tdIndicators.style.cursor = 'help';
                tdIndicators.style.textDecoration = 'underline dotted var(--border-light)';
            }
            
            const tdVerdict = document.createElement('td');
            tdVerdict.textContent = log.human_verdict;
            tdVerdict.style.fontWeight = '600';
            tdVerdict.style.color = log.human_verdict === 'Malicious'
                ? 'var(--threat-color)'
                : (log.human_verdict === 'Spam' ? 'var(--warning-color)' : 'var(--safe-color)');
            
            const tdAction = document.createElement('td');
            tdAction.style.display = 'flex';
            tdAction.style.alignItems = 'center';
            tdAction.style.justifyContent = 'center';
            tdAction.style.gap = '0.35rem';

            const loadHistoryLog = () => {
                const rawEmail = `From: ${log.from}\nSubject: ${log.subject}\n\n${log.body_text}`;
                emailInput.value = rawEmail;
                resetReview('From feedback history');
                switchTab('assess');
                analyzeEmailText(rawEmail, false);
                showToast("Loaded email from history log");
            };

            const btnLoad = document.createElement('button');
            btnLoad.type = 'button';
            btnLoad.className = 'btn-history-load';
            btnLoad.textContent = 'Load';
            btnLoad.setAttribute('aria-label', `Load log entry for ${log.subject || 'untitled message'}`);
            btnLoad.addEventListener('click', loadHistoryLog);
            
            const btnDelete = document.createElement('button');
            btnDelete.className = 'btn-delete-row';
            btnDelete.title = 'Delete this entry';
            btnDelete.setAttribute('aria-label', `Delete log entry for ${log.subject || 'untitled message'}`);
            btnDelete.innerHTML = `
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                    <polyline points="3 6 5 6 21 6"/>
                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                    <line x1="10" y1="11" x2="10" y2="17"/>
                    <line x1="14" y1="11" x2="14" y2="17"/>
                </svg>
            `;
            
            btnDelete.addEventListener('click', async (e) => {
                e.stopPropagation();
                if (confirm(`Delete log entry "${log.subject}"?`)) {
                    try {
                        const delResponse = await fetch('/api/delete_log', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ timestamp: log.timestamp })
                        });
                        if (!delResponse.ok) throw new Error();
                        showToast("Log entry deleted successfully.");
                        loadHistoryTable();
                    } catch (err) {
                        showToast("Failed to delete log entry.");
                    }
                }
            });
            
            tdAction.append(btnLoad, btnDelete);
            
            tr.appendChild(tdDate);
            tr.appendChild(tdSender);
            tr.appendChild(tdSubj);
            tr.appendChild(tdIndicators);
            tr.appendChild(tdVerdict);
            tr.appendChild(tdAction);
            
            historyTableBody.appendChild(tr);
        });
        
        // Re-initialize custom triggers inside history table
        initSafeFocus();
    } catch (err) {
        historyTableBody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--threat-color);">Failed to load feedback log file.</td></tr>';
    }
}

// Safe Focus and Keyboard Accessibility Initializer
function initSafeFocus() {
    // Select elements that represent custom interactive triggers (removal actions, modal triggers, close controls)
    const customInteractive = document.querySelectorAll('.whitelist-tag-remove, .modal-close');
    
    customInteractive.forEach((element) => {
        // Safe Assignment: only apply to elements lacking native focus capabilities
        if (!element.hasAttribute('tabindex')) {
            element.tabIndex = 0;
        }
        if (!element.hasAttribute('role')) {
            element.setAttribute('role', 'button');
        }
        if (!element.hasAttribute('aria-label')) {
            const domain = element.getAttribute('data-domain');
            if (domain) {
                element.setAttribute('aria-label', `Remove ${domain} from whitelist`);
            } else {
                element.setAttribute('aria-label', 'Close dialog');
            }
        }
        
        // Bind standard activation keys (Space, Enter) securely to prevent trigger gaps
        if (!element.dataset.keyboardBound) {
            element.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    element.click();
                }
            });
            element.dataset.keyboardBound = "true";
        }
    });
}

// Whitelist Manager Functions
async function loadWhitelist() {
    try {
        const res = await fetch('/api/whitelist');
        if (!res.ok) throw new Error("Failed to load whitelist");
        const list = await res.json();
        
        whitelistList.innerHTML = '';
        if (list.length === 0) {
            whitelistList.innerHTML = '<span style="color: var(--text-muted); font-size: 0.75rem; font-style: italic;">No whitelisted domains.</span>';
            return;
        }
        
        list.sort().forEach(domain => {
            const tag = document.createElement('div');
            tag.className = 'whitelist-tag';
            const label = document.createElement('span');
            label.textContent = domain;
            const removeButton = document.createElement('button');
            removeButton.type = 'button';
            removeButton.className = 'whitelist-tag-remove';
            removeButton.dataset.domain = domain;
            removeButton.setAttribute('aria-label', `Remove ${domain} from whitelist`);
            removeButton.textContent = '×';
            removeButton.addEventListener('click', () => deleteWhitelistDomain(domain));
            tag.append(label, removeButton);
            whitelistList.appendChild(tag);
        });
        
        // Re-initialize dynamic custom triggers inside settings view
        initSafeFocus();
    } catch (err) {
        console.error("Whitelist error:", err);
    }
}

async function addWhitelistDomain(domain) {
    domain = domain.trim();
    if (!domain) return;

    try {
        const res = await fetch('/api/whitelist/add', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });
        const data = await res.json();
        if (res.ok && data.status === 'success') {
            showToast(`Whitelisted ${data.domain || domain}`);
            whitelistInput.value = '';
            loadWhitelist();
        } else {
            showToast(data.error || "Invalid domain format (e.g. example.com)");
        }
    } catch (err) {
        showToast(err.message);
    }
}

async function deleteWhitelistDomain(domain) {
    try {
        const res = await fetch('/api/whitelist/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });
        const data = await res.json();
        if (data.status === 'success') {
            showToast(`Removed ${domain} from whitelist`);
            loadWhitelist();
        } else {
            showToast("Failed to remove domain");
        }
    } catch (err) {
        showToast(err.message);
    }
}

// Add whitelist event listeners
addWhitelistBtn.addEventListener('click', () => {
    addWhitelistDomain(whitelistInput.value);
});

whitelistInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
        addWhitelistDomain(whitelistInput.value);
    }
});

// Visual Tab vs Annotated Tab email sandboxing logic
const btnViewAnnotated = document.getElementById('btnViewAnnotated');
const btnViewVisual = document.getElementById('btnViewVisual');
const forensicBodyEl = document.getElementById('forensicBody');
const visualSandboxContainer = document.getElementById('visualSandboxContainer');
const visualSandboxIframe = document.getElementById('visualSandboxIframe');

btnViewAnnotated.addEventListener('click', () => {
    btnViewAnnotated.setAttribute('aria-selected', 'true');
    btnViewVisual.setAttribute('aria-selected', 'false');
    btnViewAnnotated.style.backgroundColor = 'var(--card-bg)';
    btnViewAnnotated.style.fontWeight = '600';
    btnViewAnnotated.style.color = 'var(--text-main)';
    
    btnViewVisual.style.backgroundColor = 'transparent';
    btnViewVisual.style.fontWeight = '500';
    btnViewVisual.style.color = 'var(--text-muted)';
    
    forensicBodyEl.style.display = 'block';
    forensicBodyEl.setAttribute('aria-hidden', 'false');
    visualSandboxContainer.style.display = 'none';
    visualSandboxContainer.setAttribute('aria-hidden', 'true');
});

btnViewVisual.addEventListener('click', () => {
    btnViewVisual.setAttribute('aria-selected', 'true');
    btnViewAnnotated.setAttribute('aria-selected', 'false');
    btnViewVisual.style.backgroundColor = 'var(--card-bg)';
    btnViewVisual.style.fontWeight = '600';
    btnViewVisual.style.color = 'var(--text-main)';
    
    btnViewAnnotated.style.backgroundColor = 'transparent';
    btnViewAnnotated.style.fontWeight = '500';
    btnViewAnnotated.style.color = 'var(--text-muted)';
    
    forensicBodyEl.style.display = 'none';
    forensicBodyEl.setAttribute('aria-hidden', 'true');
    visualSandboxContainer.style.display = 'block';
    visualSandboxContainer.setAttribute('aria-hidden', 'false');
});

// Update displayForensics with an inert email preview and opt-in link tracing.
const originalDisplayForensics = displayForensics;
displayForensics = function(result) {
    originalDisplayForensics(result);
    
    // Reset back to Annotated Tab initially on fresh load
    btnViewAnnotated.click();
    
    // Populate iframe
    const bodyHtml = result.metadata.body_html || '';
    const bodyText = result.metadata.body_text || '';
    if (bodyHtml) {
        visualSandboxIframe.srcdoc = `
            <!DOCTYPE html>
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:">
            <meta name="referrer" content="no-referrer">
            ${bodyHtml}`;
    } else {
        const escaped = escapeHtml(bodyText).replace(/\n/g, '<br>');
        visualSandboxIframe.srcdoc = `
            <!DOCTYPE html>
            <html>
            <head>
                <style>
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                        font-size: 13px;
                        line-height: 1.5;
                        color: #333333;
                        margin: 16px;
                        padding: 0;
                        background: #ffffff;
                        word-wrap: break-word;
                        white-space: pre-wrap;
                    }
                </style>
            </head>
            <body>${escaped}</body>
            </html>
        `;
    }

    // Render the same preview cards without contacting any destination. Tracing
    // starts only after the analyst explicitly selects a link.
    const tracedLinksGrid = document.getElementById('tracedLinksGrid');
    
    if (tracedLinksGrid) {
        tracedLinksGrid.innerHTML = '';
        
        const links = result.heuristics.defanged_links || [];
        if (links.length === 0) {
            tracedLinksGrid.innerHTML = `
                <div style="text-align: center; padding: 1.5rem; color: var(--text-muted); font-size: 0.8rem; font-style: italic; grid-column: span 2;">
                    No links detected in this email.
                </div>`;
        } else {
            links.slice(0, 20).forEach((l, idx) => {
                const card = document.createElement('div');
                card.className = 'traced-link-preview-card';
                card.innerHTML = `
                    <div class="traced-link-info-col">
                        <div class="traced-link-label">Link #${idx + 1}</div>
                        <div class="traced-link-source-url" title="${escapeHtml(l.defanged)}">
                            Source: <span>${escapeHtml(l.defanged)}</span>
                        </div>
                        <div class="traced-link-loading-status">
                            <span style="font-size: 0.72rem; color: var(--text-muted);">No network request has been made.</span>
                        </div>
                        <button type="button" class="btn-preview-link trace-card-btn" style="margin:0;align-self:flex-start;">Trace redirects</button>
                    </div>
                    <div class="traced-link-image-col">
                        <div class="traced-link-thumb-placeholder">
                            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color: var(--text-muted); opacity: 0.4;">
                                <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
                                <circle cx="9" cy="9" r="2"/>
                                <path d="M21 15l-3.08-3.08a2 2 0 0 0-2.83 0L12 15l-4-4-5 5"/>
                            </svg>
                        </div>
                    </div>
                `;
                tracedLinksGrid.appendChild(card);
                const statusEl = card.querySelector('.traced-link-loading-status');
                const thumbEl = card.querySelector('.traced-link-image-col');
                const traceButton = card.querySelector('.trace-card-btn');

                traceButton.addEventListener('click', async () => {
                    traceButton.disabled = true;
                    traceButton.textContent = 'Tracing…';
                    statusEl.innerHTML = '<span style="font-size:0.72rem;color:var(--text-muted);">Opening the isolated tracer…</span>';
                    try {
                        const response = await fetch('/api/analyze-link', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ url: l.original })
                        });
                        const data = await response.json().catch(() => ({}));
                        if (!response.ok || data.status !== 'success') {
                            throw new Error(data.message || data.error || 'Trace failed');
                        }
                        if (currentResult !== result) return;

                        // Render concise redirect path steps
                        const pathSteps = [];
                        (data.redirect_chain || []).forEach((step) => {
                            try {
                                const urlObj = new URL(step.replace(/\[\.\]/g, '.').replace('hxxps', 'https').replace('hxxp', 'http'));
                                pathSteps.push(urlObj.hostname);
                            } catch (_) {
                                pathSteps.push('Redirect Destination');
                            }
                        });
                        
                        const pathString = pathSteps.map(p => `<code>${escapeHtml(p)}</code>`).join(' ➔ ');
                        
                        statusEl.innerHTML = `
                            <div style="margin-top: 0.25rem;">
                                <strong style="font-size: 0.75rem; color: var(--text-main);">Final Title:</strong> 
                                <span style="font-size: 0.72rem; color: var(--text-muted);">${escapeHtml(data.title || 'No Title')}</span>
                            </div>
                            <div style="margin-top: 0.25rem; font-size: 0.7rem; color: var(--text-muted); word-break: break-all;">
                                <strong style="color: var(--text-main);">Chain:</strong> ${pathString}
                            </div>
                        `;

                        if (typeof data.screenshot === 'string' && data.screenshot.startsWith('data:image/png;base64,')) {
                            const image = document.createElement('img');
                            image.className = 'traced-link-thumbnail-img';
                            image.src = data.screenshot;
                            image.alt = 'Webpage Preview';
                            image.title = 'Click to view full size';
                            image.addEventListener('click', () => {
                                openScreenshotLightbox(data.screenshot, data.final_url, data.title);
                            });
                            thumbEl.replaceChildren(image);
                        }
                        traceButton.textContent = 'Trace complete';
                    } catch (err) {
                        statusEl.innerHTML = `
                            <span style="color: var(--threat-color); font-size: 0.72rem; font-weight: 500;">
                                ⚠️ Trace Failed: ${escapeHtml(err.message)}
                            </span>
                        `;
                        traceButton.disabled = false;
                        traceButton.textContent = 'Retry trace';
                    }
                });
            });
            if (links.length > 20) {
                const note = document.createElement('div');
                note.className = 'traced-link-loading-status';
                note.textContent = `${links.length - 20} additional links were omitted to keep this view responsive.`;
                tracedLinksGrid.appendChild(note);
            }
        }
    }
};

// ================================================================
// Playwright Screenshot Sandbox Modal — dual-mode (static + live)
// ================================================================
const screenshotModal = document.getElementById('screenshotModal');
const modalCloseBtn   = document.getElementById('modalCloseBtn');
const modalBody       = document.getElementById('modalBody');

let sandboxLiveMode    = false;
let sandboxCurrentUrl  = '';
let sandboxRequestController = null;
let sandboxRequestGeneration = 0;

const dialogStack = [];
const backgroundRegions = [
    document.querySelector('.app-header'),
    document.querySelector('.grid-container'),
].filter(Boolean);

function syncDialogAccessibility() {
    const topEntry = dialogStack[dialogStack.length - 1];
    backgroundRegions.forEach(region => {
        region.inert = Boolean(topEntry);
        if (topEntry) region.setAttribute('aria-hidden', 'true');
        else region.removeAttribute('aria-hidden');
    });
    document.querySelectorAll('.modal-overlay').forEach(dialog => {
        const isActive = dialog.classList.contains('active');
        dialog.inert = Boolean(isActive && (!topEntry || topEntry.dialog !== dialog));
        dialog.setAttribute('aria-hidden', isActive ? 'false' : 'true');
    });
}

function showDialog(dialog, closeCallback, preferredFocus) {
    let entry = dialogStack.find(item => item.dialog === dialog);
    if (!entry) {
        entry = {
            dialog,
            closeCallback,
            preferredFocus,
            returnFocus: document.activeElement,
        };
        dialogStack.push(entry);
    }
    dialog.classList.add('active');
    syncDialogAccessibility();
    requestAnimationFrame(() => {
        const target = preferredFocus || dialog.querySelector('button, input, [href], [tabindex]:not([tabindex="-1"])') || dialog;
        target.focus();
    });
}

function hideDialog(dialog) {
    const index = dialogStack.findIndex(item => item.dialog === dialog);
    const entry = index >= 0 ? dialogStack.splice(index, 1)[0] : null;
    dialog.classList.remove('active');
    syncDialogAccessibility();
    const topEntry = dialogStack[dialogStack.length - 1];
    const restoreTarget = entry?.returnFocus;
    if (restoreTarget?.isConnected && (!topEntry || topEntry.dialog.contains(restoreTarget))) {
        restoreTarget.focus();
    } else if (topEntry) {
        (topEntry.preferredFocus || topEntry.dialog).focus();
    }
}

function beginSandboxRequest() {
    if (sandboxRequestController) sandboxRequestController.abort();
    sandboxRequestController = new AbortController();
    return {
        controller: sandboxRequestController,
        generation: ++sandboxRequestGeneration,
    };
}

function invalidateSandboxRequest() {
    sandboxRequestGeneration += 1;
    if (sandboxRequestController) sandboxRequestController.abort();
    sandboxRequestController = null;
}

document.addEventListener('keydown', (e) => {
    const topEntry = dialogStack[dialogStack.length - 1];
    if (!topEntry) return;
    if (e.key === 'Escape') {
        e.preventDefault();
        topEntry.closeCallback();
        return;
    }
    if (e.key !== 'Tab') return;
    const focusable = [...topEntry.dialog.querySelectorAll(
        'button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex="-1"])'
    )].filter(element => element.getClientRects().length > 0);
    if (focusable.length === 0) {
        e.preventDefault();
        topEntry.dialog.focus();
        return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
    } else if (!topEntry.dialog.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
    }
});

async function closeSandboxModal() {
    invalidateSandboxRequest();
    hideDialog(screenshotModal);
    if (sandboxLiveMode) {
        sandboxLiveMode = false;
        try {
            await fetch('/api/sandbox/stop', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: '{}'
            });
        } catch (_) {}
    }
}

modalCloseBtn.addEventListener('click', closeSandboxModal);

screenshotModal.addEventListener('click', (e) => {
    if (e.target === screenshotModal) closeSandboxModal();
});

// ── Static screenshot (safe read-only preview) ──
async function openScreenshotSandbox(rawUrl) {
    const request = beginSandboxRequest();
    sandboxCurrentUrl = rawUrl;
    sandboxLiveMode   = false;
    showDialog(screenshotModal, closeSandboxModal, modalCloseBtn);

    modalBody.innerHTML = `
        <div class="sandbox-loading">
            <div class="sandbox-spinner"></div>
            <span>Capturing safe static snapshot…</span>
            <span style="font-size:0.7rem;color:var(--text-muted);text-align:center;max-width:400px;word-break:break-all;">${escapeHtml(rawUrl)}</span>
        </div>`;

    try {
        const res = await fetch('/api/screenshot', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: rawUrl }),
            signal: request.controller.signal,
        }).then(r => r.json());

        if (request.generation !== sandboxRequestGeneration || !screenshotModal.classList.contains('active')) return;

        if (res.status === 'success') {
            renderStaticScreenshot(rawUrl, res.image);
        } else {
            renderSandboxError(res.message);
        }
    } catch (err) {
        if (err.name === 'AbortError' || request.generation !== sandboxRequestGeneration) return;
        renderSandboxError(err.message);
    }
}

function renderStaticScreenshot(url, imageData) {
    modalBody.innerHTML = `
        <img src="${imageData}" class="screenshot-img" id="sandboxImg" alt="Safe Web Preview">
        <div class="sandbox-static-footer">
            <span style="font-size:0.75rem;color:var(--text-muted);">
                Static snapshot — scripting &amp; active controls fully isolated
            </span>
            <button class="sandbox-golive-btn" id="goLiveBtn">
                <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                    <circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/>
                </svg>
                Go Live
            </button>
        </div>`;
    document.getElementById('goLiveBtn').addEventListener('click', () => openLiveSandbox(url));
}

// ── Live interactive sandbox ──
async function openLiveSandbox(rawUrl) {
    const request = beginSandboxRequest();
    sandboxLiveMode   = true;
    sandboxCurrentUrl = rawUrl;

    modalBody.innerHTML = `
        <div class="sandbox-loading">
            <div class="sandbox-spinner"></div>
            <span>Starting live browser session…</span>
            <span style="font-size:0.7rem;color:var(--text-muted);">⚠️ Interactive mode — all navigation stays inside this isolated sandbox</span>
        </div>`;

    try {
        const res = await fetch('/api/sandbox/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: rawUrl }),
            signal: request.controller.signal,
        }).then(r => r.json());

        if (request.generation !== sandboxRequestGeneration || !screenshotModal.classList.contains('active')) return;

        if (res.status === 'success') {
            sandboxCurrentUrl = res.current_url || rawUrl;
            renderLiveSandbox(res.image, sandboxCurrentUrl);
        } else {
            sandboxLiveMode = false;
            renderSandboxError(res.message);
        }
    } catch (err) {
        if (err.name === 'AbortError' || request.generation !== sandboxRequestGeneration) return;
        sandboxLiveMode = false;
        renderSandboxError(err.message);
    }
}

function renderLiveSandbox(imageData, currentUrl) {
    modalBody.innerHTML = `
        <div class="sandbox-toolbar">
            <div class="sandbox-nav-row">
                <button class="sandbox-nav-btn" id="sbBack" title="Back">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="15 18 9 12 15 6"/></svg>
                </button>
                <button class="sandbox-nav-btn" id="sbForward" title="Forward">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="9 18 15 12 9 6"/></svg>
                </button>
                <button class="sandbox-nav-btn" id="sbScrollUp" title="Scroll Up">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="18 15 12 9 6 15"/></svg>
                </button>
                <button class="sandbox-nav-btn" id="sbScrollDown" title="Scroll Down">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="6 9 12 15 18 9"/></svg>
                </button>
                <input type="text" class="sandbox-url-bar" id="sandboxUrlBar"
                       value="${escapeHtml(currentUrl)}" placeholder="Enter URL…">
                <button class="sandbox-go-btn" id="sbGo">Go</button>
            </div>
        </div>
        <div class="sandbox-img-wrapper" id="sandboxImgWrapper">
            <img src="${imageData}" class="screenshot-img sandbox-img-interactive" id="sandboxImg" alt="Live Browser">
            <div class="sandbox-img-overlay" id="sandboxImgOverlay">
                <div class="sandbox-spinner"></div>
            </div>
        </div>
        <div class="sandbox-keyboard-row">
            <input type="text" class="sandbox-type-input" id="sandboxTypeInput" placeholder="⌨️ Type text here…">
            <button class="sandbox-key-btn" id="sbSendText" title="Send text">Send</button>
            <button class="sandbox-key-btn" id="sbEnter" title="Enter key">↵</button>
            <button class="sandbox-key-btn" id="sbBackspace" title="Backspace">⌫</button>
            <button class="sandbox-key-btn" id="sbTab" title="Tab key">Tab</button>
            <button class="sandbox-key-btn" id="sbEsc" title="Escape key">Esc</button>
        </div>
        <div class="sandbox-live-footer">
            <span class="sandbox-live-badge">● LIVE</span>
            <span style="font-size:0.7rem;color:var(--text-muted);">
                Click the image to interact · Type below · Scroll via toolbar buttons · All traffic is sandboxed
            </span>
        </div>`;

    attachLiveSandboxListeners();
}

function attachLiveSandboxListeners() {
    const img     = document.getElementById('sandboxImg');
    const overlay = document.getElementById('sandboxImgOverlay');

    // ── Image click → sandbox click ──
    img.addEventListener('click', async (e) => {
        const rect = img.getBoundingClientRect();
        const xPct = (e.clientX - rect.left) / rect.width;
        const yPct = (e.clientY - rect.top)  / rect.height;
        await sandboxAction('/api/sandbox/click', { x_pct: xPct, y_pct: yPct }, overlay, img);
    });

    // ── Navigation buttons ──
    document.getElementById('sbBack').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Alt+ArrowLeft' }, overlay, img));
    document.getElementById('sbForward').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Alt+ArrowRight' }, overlay, img));

    // ── Scroll buttons ──
    document.getElementById('sbScrollUp').addEventListener('click',
        () => sandboxAction('/api/sandbox/scroll', { direction: 'up' }, overlay, img));
    document.getElementById('sbScrollDown').addEventListener('click',
        () => sandboxAction('/api/sandbox/scroll', { direction: 'down' }, overlay, img));

    // ── URL bar ──
    const urlBar = document.getElementById('sandboxUrlBar');
    const goBtn  = document.getElementById('sbGo');
    const doNav  = async () => {
        const url = urlBar.value.trim();
        if (url) await sandboxAction('/api/sandbox/navigate', { url }, overlay, img);
    };
    goBtn.addEventListener('click', doNav);
    urlBar.addEventListener('keydown', (e) => { if (e.key === 'Enter') doNav(); });

    // ── Virtual keyboard ──
    const typeInput = document.getElementById('sandboxTypeInput');
    const sendType  = async () => {
        const text = typeInput.value;
        if (!text) return;
        typeInput.value = '';
        await sandboxAction('/api/sandbox/type', { text }, overlay, img);
    };
    document.getElementById('sbSendText').addEventListener('click', sendType);
    typeInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') sendType(); });

    document.getElementById('sbEnter').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Enter' }, overlay, img));
    document.getElementById('sbBackspace').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Backspace' }, overlay, img));
    document.getElementById('sbTab').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Tab' }, overlay, img));
    document.getElementById('sbEsc').addEventListener('click',
        () => sandboxAction('/api/sandbox/key', { key: 'Escape' }, overlay, img));
}

// ── Generic sandbox action helper ──
async function sandboxAction(endpoint, payload, overlay, img) {
    overlay.classList.add('active');
    try {
        const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        }).then(r => r.json());

        if (res.status === 'success') {
            img.src = res.image;
            sandboxCurrentUrl = res.current_url || sandboxCurrentUrl;
            const bar = document.getElementById('sandboxUrlBar');
            if (bar) bar.value = sandboxCurrentUrl;
        } else {
            showToast(res.message || 'Sandbox error');
        }
    } catch (err) {
        showToast('Sandbox: ' + err.message);
    } finally {
        overlay.classList.remove('active');
    }
}

function renderSandboxError(message) {
    modalBody.innerHTML = `
        <div style="text-align:center;padding:2rem;color:var(--threat-color);">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-bottom:0.5rem;display:inline-block;">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
            <h4 style="font-weight:600;font-size:0.85rem;margin-bottom:0.5rem;">Sandbox Error</h4>
            <p style="font-size:0.75rem;color:var(--text-muted);line-height:1.45;max-width:450px;margin:0 auto;">${escapeHtml(message)}</p>
        </div>`;
}

// Keyboard navigation for sidebar and navigation menu elements
document.addEventListener('DOMContentLoaded', function () {
    // Configured to support both legacy "nav a" elements and current ".nav-bar .nav-item" buttons
    const navLinks = document.querySelectorAll('nav a, .nav-bar .nav-item');
    let currentIndex = 0;

    navLinks.forEach((link, index) => {
        link.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                const direction = e.key === 'ArrowDown' ? 1 : -1;
                currentIndex = (currentIndex + direction + navLinks.length) % navLinks.length;
                navLinks[currentIndex].focus();
            }
        });

        // Track focus on click/manual select to keep active focus index accurate
        link.addEventListener('focus', function () {
            currentIndex = index;
        });
    });

    // Run safe focus initializer on initial page load
    initSafeFocus();
});

// ================================================================
// Deep Link Trace Sandbox Modal
// ================================================================
const linkTraceModal = document.getElementById('linkTraceModal');
const linkTraceCloseBtn = document.getElementById('linkTraceCloseBtn');
const linkTraceBody = document.getElementById('linkTraceBody');
let linkTraceRequestController = null;
let linkTraceRequestGeneration = 0;

function closeLinkTraceModal() {
    linkTraceRequestGeneration += 1;
    if (linkTraceRequestController) linkTraceRequestController.abort();
    linkTraceRequestController = null;
    hideDialog(linkTraceModal);
}

linkTraceCloseBtn.addEventListener('click', closeLinkTraceModal);
linkTraceModal.addEventListener('click', (e) => {
    if (e.target === linkTraceModal) closeLinkTraceModal();
});

async function openLinkTraceSandbox(rawUrl) {
    if (linkTraceRequestController) linkTraceRequestController.abort();
    linkTraceRequestController = new AbortController();
    const requestController = linkTraceRequestController;
    const requestGeneration = ++linkTraceRequestGeneration;
    showDialog(linkTraceModal, closeLinkTraceModal, linkTraceCloseBtn);
    
    linkTraceBody.innerHTML = `
        <div class="sandbox-loading">
            <div class="sandbox-spinner"></div>
            <span>Spinning up isolated sandbox...</span>
            <span style="font-size:0.7rem;color:var(--text-muted);text-align:center;max-width:400px;word-break:break-all;">Following redirect path for: ${escapeHtml(rawUrl)}</span>
        </div>`;
        
    try {
        const res = await fetch('/api/analyze-link', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: rawUrl }),
            signal: requestController.signal,
        }).then(r => r.json());

        if (requestGeneration !== linkTraceRequestGeneration || !linkTraceModal.classList.contains('active')) return;
        
        if (res.status === 'success') {
            renderLinkTraceResult(res);
        } else {
            renderLinkTraceError(res.message);
        }
    } catch (err) {
        if (err.name === 'AbortError' || requestGeneration !== linkTraceRequestGeneration) return;
        renderLinkTraceError(err.message);
    }
}

function renderLinkTraceResult(data) {
    // Generate HTML for the redirect chain
    let chainHtml = '';
    data.redirect_chain.forEach((step, idx) => {
        const isLast = idx === data.redirect_chain.length - 1;
        chainHtml += `
            <div class="trace-step-item">
                <div class="trace-step-num">${idx + 1}</div>
                <div class="trace-step-content">
                    <span class="trace-step-url">${escapeHtml(step)}</span>
                    ${isLast ? `<span class="trace-step-final-tag">Final Destination</span>` : ''}
                </div>
            </div>
        `;
        if (!isLast) {
            chainHtml += `
                <div class="trace-step-connector">
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
                        <line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>
                    </svg>
                </div>
            `;
        }
    });

    // Generate HTML for secondary links
    let linksHtml = '';
    if (data.secondary_links.length === 0) {
        linksHtml = `<span style="color: var(--text-muted); font-style: italic; font-size: 0.75rem;">No secondary links detected on page.</span>`;
    } else {
        linksHtml = `
            <div class="secondary-links-grid">
                ${data.secondary_links.map(l => `
                    <div class="secondary-link-card">
                        <span class="secondary-link-anchor">${escapeHtml(l.anchor || 'Link')}</span>
                        <span class="secondary-link-url" title="${escapeHtml(l.defanged)}">${escapeHtml(l.defanged)}</span>
                    </div>
                `).join('')}
            </div>
        `;
    }

    linkTraceBody.innerHTML = `
        <div class="trace-result-layout">
            <div class="trace-left-col">
                <div class="trace-section">
                    <div class="trace-section-header">
                        <span class="trace-section-title">Redirect Path</span>
                    </div>
                    <div class="trace-chain-container">
                        ${chainHtml}
                    </div>
                </div>
                
                <div class="trace-section" style="margin-top: 1.5rem;">
                    <div class="trace-section-header">
                        <span class="trace-section-title">Secondary Links (${data.secondary_links.length})</span>
                    </div>
                    <div class="trace-links-container">
                        ${linksHtml}
                    </div>
                </div>
            </div>
            
            <div class="trace-right-col">
                <div class="trace-section">
                    <div class="trace-section-header">
                        <span class="trace-section-title">Page Snapshot</span>
                    </div>
                    <div style="font-size: 0.8rem; font-weight: 600; color: var(--text-main); margin-bottom: 0.5rem; word-break: break-all;">
                        Title: <span style="font-weight: 500; color: var(--text-muted);">${escapeHtml(data.title)}</span>
                    </div>
                    <div class="trace-screenshot-container">
                        <img src="${data.screenshot}" class="trace-screenshot-img" alt="Final Destination Web Page Preview">
                    </div>
                    <div style="margin-top: 0.5rem; text-align: center;">
                        <span style="font-size:0.7rem;color:var(--text-muted);">
                            Headless browser snapshot - scripts, forms, and trackers disabled
                        </span>
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderLinkTraceError(message) {
    linkTraceBody.innerHTML = `
        <div style="text-align:center;padding:2rem;color:var(--threat-color);">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="margin-bottom:0.5rem;display:inline-block;">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
            </svg>
            <h4 style="font-weight:600;font-size:0.85rem;margin-bottom:0.5rem;">Tracer Error</h4>
            <p style="font-size:0.75rem;color:var(--text-muted);line-height:1.45;max-width:450px;margin:0 auto;">${escapeHtml(message)}</p>
        </div>`;
}

// ================================================================
// Screenshot Lightbox Modal Logic
// ================================================================
const screenshotLightboxModal = document.getElementById('screenshotLightboxModal');
const lightboxCloseBtn = document.getElementById('lightboxCloseBtn');
const lightboxImg = document.getElementById('lightboxImg');
const lightboxCaption = document.getElementById('lightboxCaption');

function openScreenshotLightbox(src, defangedUrl, title) {
    lightboxImg.src = src;
    lightboxCaption.innerHTML = `
        <div style="font-weight:600; color:#ffffff; font-size:0.88rem;">${escapeHtml(title || 'Page Preview')}</div>
        <div style="font-family:'JetBrains Mono', monospace; color:#cbd5e0; font-size:0.72rem; margin-top:0.25rem; word-break:break-all;">Destination: ${escapeHtml(defangedUrl)}</div>
    `;
    showDialog(screenshotLightboxModal, closeScreenshotLightbox, lightboxCloseBtn);
}

function closeScreenshotLightbox() {
    hideDialog(screenshotLightboxModal);
    setTimeout(() => {
        lightboxImg.src = '';
    }, 200);
}

lightboxCloseBtn.addEventListener('click', closeScreenshotLightbox);
screenshotLightboxModal.addEventListener('click', (e) => {
    if (e.target === screenshotLightboxModal) closeScreenshotLightbox();
});
