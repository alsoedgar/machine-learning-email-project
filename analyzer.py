import os
import sys
import json
import csv
import threading
import base64
import hashlib
import re
import socket
import ipaddress
import tempfile
import time
import shutil
from datetime import datetime

# Import modular components
from utils.parser import EmailParser
from utils.heuristics import HeuristicsAnalyzer, defang_url
from models.classifier import NaiveBayesClassifier
from utils.features import EmailFeatureExtractor
from models.ensemble import HybridPhishingClassifier

# ---------------------------------------------------------------------------
# Module-level persistent browser sandbox state (shared across HTTP requests)
# ---------------------------------------------------------------------------
_sandbox_pw = None
_sandbox_browser = None
_sandbox_page = None
_sandbox_current_url = ''
_sandbox_lock = threading.Lock()

from utils.parser import sanitize_input

def analyze_data(data):
    sanitized_data = sanitize_input(data)
    # Use the sanitized data for processing
    # Example: process the data here
    return f"Analyzed: {sanitized_data}"

def _undefang_url(url):
    """Converts a defanged URL back to a real navigable URL."""
    real = url.strip()
    if real.lower().startswith('hxxps://'):
        real = 'https://' + real[8:]
    elif real.lower().startswith('hxxp://'):
        real = 'http://' + real[7:]
    real = real.replace('[.]', '.')
    return real

def _is_safe_destination_url(url):
    """
    Validates that a URL does not point to the loopback address or private intranet subnets.
    Also blocks specific Docker host gateway domains (e.g. host.docker.internal) to isolate Windows host services.
    Performs DNS resolution to catch DNS rebinding attempts.
    """
    try:
        from urllib.parse import urlparse
        real_url = _undefang_url(url)
        if '://' not in real_url:
            real_url = 'https://' + real_url
            
        parsed = urlparse(real_url)
        if parsed.scheme.lower() not in {'http', 'https'}:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        try:
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme.lower() == 'https' else 80
        except ValueError:
            return False
        if not 1 <= port <= 65535:
            return False
            
        lower_host = hostname.lower().rstrip('.')
        blocked_names = {
            'localhost', 'host.docker.internal', 'gateway.docker.internal',
            'host.wsl', 'metadata.google.internal'
        }
        if (
            lower_host in blocked_names
            or lower_host.endswith(('.localhost', '.local', '.internal', '.home', '.lan'))
        ):
            return False

        try:
            literal = ipaddress.ip_address(lower_host.strip('[]'))
            addresses = {literal}
        except ValueError:
            addresses = {
                ipaddress.ip_address(item[4][0])
                for item in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            }
        if not addresses or any(not address.is_global for address in addresses):
            return False
            
        return True
    except Exception:
        # Block on failure to resolve or invalid formats to be safe
        return False


def _is_safe_websocket_url(url):
    """Apply the HTTP destination policy to ws:// and wss:// endpoints."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(_undefang_url(url))
        if parsed.scheme.lower() not in {'ws', 'wss'}:
            return False
        http_scheme = 'https' if parsed.scheme.lower() == 'wss' else 'http'
        return _is_safe_destination_url(parsed._replace(scheme=http_scheme).geturl())
    except Exception:
        return False


def _install_context_network_guards(context):
    """Cover every page, popup, and WebSocket in a Playwright context."""
    def handle_route(route, request):
        try:
            if _is_safe_destination_url(request.url):
                route.continue_()
            else:
                route.abort('blockedbyclient')
        except Exception:
            route.abort('failed')

    def handle_websocket(websocket_route):
        try:
            if _is_safe_websocket_url(websocket_route.url):
                websocket_route.connect_to_server()
            else:
                websocket_route.close(code=1008, reason='Destination blocked')
        except Exception:
            try:
                websocket_route.close(code=1011, reason='Validation failed')
            except Exception:
                pass

    context.route('**/*', handle_route)
    context.route_web_socket('**/*', handle_websocket)

def _sandbox_screenshot():
    """Internal: capture PNG screenshot from active sandbox page as base64 data URI."""
    screenshot_bytes = _sandbox_page.screenshot(type='png')
    encoded = base64.b64encode(screenshot_bytes).decode('utf-8')
    return f'data:image/png;base64,{encoded}'

def get_seed_dataset():
    """Load and validate the bundled seed data.

    A corrupt or missing corpus must fail closed. Older releases silently built
    an empty classifier that labeled every message Safe.
    """
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.dirname(os.path.abspath(__file__))
    seed_path = os.path.join(base_path, "data", "seed_dataset.json")
    with open(seed_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
    if not isinstance(data, dict) or not all(isinstance(data.get(key), list) for key in ('safe', 'malicious', 'spam')):
        raise RuntimeError("Seed dataset is missing required Safe, Malicious, or Spam groups")

    emails = []
    labels = []
    for source_key, label in (("safe", "Safe"), ("malicious", "Malicious"), ("spam", "Spam")):
        for entry in data[source_key]:
            if not isinstance(entry, dict):
                continue
            subject = str(entry.get("subject", ""))
            body = str(entry.get("body", ""))
            if not (subject.strip() or body.strip()):
                continue

            # The bundled CEAS sample incorrectly mapped a repeated legitimate
            # CNN newsletter campaign to Malicious. Treat these bulk campaigns
            # as Spam until the dataset carries source-quality labels.
            if label == "Malicious" and subject.strip() in {
                "CNN.com Daily Top 10",
                "Karma sutra and massage foreplay techniques",
            }:
                effective_label = "Spam"
            else:
                effective_label = label
            emails.append(subject + "\n" + body)
            labels.append(effective_label)

    if len(set(labels)) != 3:
        raise RuntimeError("Seed dataset does not contain all three classifier labels")
    return emails, labels

class EmailAnalyzer:
    """Unified parsing, security-rule, and TF-IDF text-model analysis."""
    def __init__(self, model_dir=None):
        try:
            is_frozen = getattr(sys, 'frozen', False)
            assets_dir = sys._MEIPASS if is_frozen else os.path.dirname(os.path.abspath(__file__))
        except Exception:
            assets_dir = os.path.dirname(os.path.abspath(__file__))

        if model_dir is None:
            if getattr(sys, 'frozen', False):
                # Packaged apps may live in a read-only directory. Keep mutable
                # model/feedback/whitelist data in the user's app-data folder.
                app_data_root = os.environ.get('LOCALAPPDATA')
                if not app_data_root:
                    app_data_root = os.path.join(os.path.expanduser('~'), '.local', 'share')
                model_dir = os.path.join(app_data_root, 'EmailAssessor')
            elif os.path.exists('/.dockerenv') or os.environ.get('IS_DOCKER') == 'true':
                model_dir = '/app/data'
            else:
                model_dir = os.path.dirname(os.path.abspath(__file__))
                
        os.makedirs(model_dir, exist_ok=True)
        self.model_dir = model_dir
        self.model_path = os.path.join(model_dir, "model_state.joblib")
        self.feedback_csv_path = os.path.join(model_dir, "feedback_log.csv")
        self.whitelist_path = os.path.join(model_dir, "whitelisted_senders.json")
        
        # Bundled assets fallback paths
        self.assets_model_path = os.path.join(assets_dir, "model_state.joblib")
        self.assets_whitelist_path = os.path.join(assets_dir, "whitelisted_senders.json")
        
        self.classifier = NaiveBayesClassifier()
        self.whitelisted_domains = set()
        if getattr(sys, 'frozen', False):
            self._migrate_legacy_state(os.path.dirname(sys.executable))
        self.load_whitelist()
        
        seed_emails, seed_labels = get_seed_dataset()
        seed_hash = self.classifier.calculate_dataset_hash(seed_emails, seed_labels)

        # Load writable model state first, fallback to read-only assets. Dataset
        # and library version checks prevent stale legacy weights from surviving.
        loaded = self.classifier.load(self.model_path, expected_dataset_hash=seed_hash)
        if not loaded:
            loaded = self.classifier.load(self.assets_model_path, expected_dataset_hash=seed_hash)
            
        if not loaded:
            self.classifier.train(seed_emails, seed_labels)
            self.classifier.seed_dataset_hash = seed_hash
            try:
                self.classifier.save(self.model_path)
            except Exception as e:
                print(f"[!] Warning: Could not save model state: {e}")
            
        self.hybrid_classifier = HybridPhishingClassifier(self.classifier)

    def _migrate_legacy_state(self, legacy_dir):
        """Move validated pre-upgrade EXE-side state into the app-data path."""
        if not legacy_dir or os.path.abspath(legacy_dir) == os.path.abspath(self.model_dir):
            return

        legacy_whitelist = os.path.join(legacy_dir, 'whitelisted_senders.json')
        if not os.path.exists(self.whitelist_path) and os.path.exists(legacy_whitelist):
            try:
                if os.path.getsize(legacy_whitelist) <= 1_000_000:
                    with open(legacy_whitelist, 'r', encoding='utf-8') as source:
                        domains = json.load(source)
                    if isinstance(domains, list):
                        normalized = {self._normalize_domain(domain) for domain in domains}
                        self.save_whitelist({domain for domain in normalized if domain})
            except Exception:
                pass

        legacy_feedback = os.path.join(legacy_dir, 'feedback_log.csv')
        if not os.path.exists(self.feedback_csv_path) and os.path.exists(legacy_feedback):
            temp_path = None
            try:
                if os.path.getsize(legacy_feedback) > 50 * 1024 * 1024:
                    return
                with open(legacy_feedback, 'r', encoding='utf-8', newline='') as source:
                    header = next(csv.reader(source), [])
                if not {'subject', 'from', 'body_text', 'human_verdict'}.issubset(set(header)):
                    return
                fd, temp_path = tempfile.mkstemp(
                    prefix='email-assessor-feedback-', suffix='.tmp', dir=self.model_dir
                )
                with os.fdopen(fd, 'wb') as target, open(legacy_feedback, 'rb') as source:
                    shutil.copyfileobj(source, target, length=1024 * 1024)
                    target.flush()
                    os.fsync(target.fileno())
                os.replace(temp_path, self.feedback_csv_path)
                temp_path = None
            except Exception:
                pass
            finally:
                if temp_path and os.path.exists(temp_path):
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass

    def load_whitelist(self):
        read_path = self.whitelist_path
        if not os.path.exists(read_path) and os.path.exists(self.assets_whitelist_path):
            read_path = self.assets_whitelist_path
            
        if not os.path.exists(read_path):
            # Trust is opt-in. Public mailbox providers must never be globally
            # whitelisted because anyone can create an account on them.
            default_whitelist = []
            self.whitelisted_domains = set(default_whitelist)
            self.save_whitelist()
        else:
            try:
                with open(read_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    if not isinstance(data, list):
                        raise ValueError("Whitelist must contain a JSON list")
                    normalized_domains = {
                        self._normalize_domain(domain) for domain in data
                    }
                    self.whitelisted_domains = {
                        domain for domain in normalized_domains if domain
                    }
            except Exception:
                self.whitelisted_domains = set()

    def save_whitelist(self, domains=None):
        domains_to_save = set(self.whitelisted_domains if domains is None else domains)
        directory = os.path.dirname(os.path.abspath(self.whitelist_path))
        temp_path = None
        try:
            os.makedirs(directory, exist_ok=True)
            fd, temp_path = tempfile.mkstemp(
                prefix='email-assessor-whitelist-', suffix='.tmp', dir=directory
            )
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(sorted(domains_to_save), f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            for attempt in range(5):
                try:
                    os.replace(temp_path, self.whitelist_path)
                    temp_path = None
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (2 ** attempt))
            return True
        except Exception:
            return False
        finally:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    def add_to_whitelist(self, domain):
        cleaned = self._normalize_domain(domain)
        if cleaned:
            updated = self.whitelisted_domains | {cleaned}
            if self.save_whitelist(updated):
                self.whitelisted_domains = updated
                return True
        return False

    @staticmethod
    def _normalize_domain(domain):
        """Return a canonical ASCII domain, or an empty string when invalid."""
        if not isinstance(domain, str):
            return ''
        candidate = domain.strip().rstrip('.')
        if not candidate or candidate.startswith('.'):
            return ''
        try:
            ascii_domain = candidate.encode('idna').decode('ascii').lower()
        except Exception:
            return ''
        if len(ascii_domain) > 253 or not re.fullmatch(
            r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',
            ascii_domain,
            re.I
        ):
            return ''
        return ascii_domain

    @staticmethod
    def _is_valid_domain(domain):
        return bool(EmailAnalyzer._normalize_domain(domain))

    def remove_from_whitelist(self, domain):
        cleaned = self._normalize_domain(domain)
        if cleaned in self.whitelisted_domains:
            updated = self.whitelisted_domains - {cleaned}
            if self.save_whitelist(updated):
                self.whitelisted_domains = updated
                return True
        return False

    def cross_reference_logs(self, sender, links, attachments):
        similarities = []
        if not os.path.exists(self.feedback_csv_path):
            return similarities
            
        sender_domain = HeuristicsAnalyzer.get_email_domain(sender)
        link_domains = {HeuristicsAnalyzer.get_domain(l['url']) for l in links if HeuristicsAnalyzer.get_domain(l['url'])}
        attachment_hashes = {att['sha256'] for att in attachments if att.get('sha256')}
        
        matches = {
            'sender_matches': 0,
            'link_matches': [],
            'attachment_matches': []
        }
        
        try:
            with open(self.feedback_csv_path, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    # Check sender domain match
                    past_sender = row.get('from', '')
                    past_sender_domain = HeuristicsAnalyzer.get_email_domain(past_sender)
                    if sender_domain and past_sender_domain == sender_domain:
                        matches['sender_matches'] += 1
                        
                    # Check links matching
                    past_links_raw = row.get('defanged_links', '[]')
                    try:
                        past_links = json.loads(past_links_raw)
                        for pl in past_links:
                            pl_url = pl.get('original', '')
                            pl_domain = HeuristicsAnalyzer.get_domain(pl_url)
                            if pl_domain and pl_domain in link_domains:
                                matches['link_matches'].append(pl_domain)
                    except Exception:
                        pass
                        
                    # Check attachments matching
                    past_atts_raw = row.get('attachments', '[]')
                    try:
                        past_atts = json.loads(past_atts_raw)
                        for pa in past_atts:
                            pa_hash = pa.get('sha256', '')
                            if pa_hash and pa_hash in attachment_hashes:
                                matches['attachment_matches'].append(pa.get('filename', 'attachment'))
                    except Exception:
                        pass
        except Exception:
            pass
            
        # Compile warnings
        if matches['sender_matches'] > 0:
            similarities.append({
                'type': 'Sender Domain',
                'value': sender_domain,
                'message': f"Sender domain ({sender_domain}) matches {matches['sender_matches']} past logged analysis session(s)."
            })
            
        unique_link_matches = list(set(matches['link_matches']))
        for lm in unique_link_matches:
            similarities.append({
                'type': 'Link Destination',
                'value': lm,
                'message': f"Hyperlink destination ({lm}) matches a link analyzed in past logged sessions."
            })
            
        unique_att_matches = list(set(matches['attachment_matches']))
        for am in unique_att_matches:
            similarities.append({
                'type': 'Attachment Hash',
                'value': am,
                'message': f"Attachment '{am}' SHA-256 hash matches a file seen in a past logged session."
            })
            
        return similarities

    def generate_personalized_summary(
        self, parsed, heuristics, ml_pred, ml_conf, ml_probs, assessment,
        metadata_features=None, rule_override=False
    ):
        summary_parts = []
        metadata_features = metadata_features or {}
        flags = heuristics['flags']
        sender_addr = parsed.get('from', '')
        sender_domain = HeuristicsAnalyzer.get_email_domain(sender_addr)
        
        # Determine dynamic slot-filled overview sentence (1-2 sentences)
        dynamic_overview = ""
        if flags.get('univ_scam_detected'):
            # Attempt to extract name of university referenced in content
            content_lower = (parsed.get('subject', '') + " " + parsed.get('body_text', '')).lower()
            univ_match = re.search(r'([a-z\-]+ university|university of [a-z\-]+)', content_lower)
            univ_name = univ_match.group(0).title() if univ_match else "a university"
            dynamic_overview = (
                f"### 🛑 Threat Alert\n"
                f"This email matches the signature of a fraudulent recruitment scam. The sender is impersonating "
                f"**{univ_name}** to offer a fake role using a public email address (`{sender_addr}`), demanding off-platform contact."
            )
        elif assessment == "POTENTIAL PHISHING":
            dynamic_overview = (
                f"### 🛑 Phishing Warning\n"
                f"This message from `{sender_domain or 'unknown source'}` triggered high-risk phishing indicators. "
                f"Treat its links, attachments, and requests as unsafe until independently verified."
            )
        elif assessment == "SPAM DETECTED":
            dynamic_overview = (
                f"### ⚠️ Spam Overview\n"
                f"This appears to be an unsolicited bulk advertisement or promotional email sent from `{sender_domain}`. "
                f"It contains common advertising vocabulary and high-frequency spam triggers."
            )
        else:
            # Check if it looks like a legitimate job post/profile match
            content_lower = (parsed.get('subject', '') + " " + parsed.get('body_text', '')).lower()
            if "job" in content_lower or "position" in content_lower or "career" in content_lower:
                dynamic_overview = (
                    f"### 🔍 Opportunity Review\n"
                    f"This email from `{sender_domain or 'an unknown sender'}` resembles a job posting or professional inquiry. "
                    f"No high-risk indicators were detected, but the opportunity has not been independently verified."
                )
            else:
                dynamic_overview = (
                    f"### 🔍 Safety Summary\n"
                    f"No high-risk markers were detected in this message from `{sender_domain or 'an unknown sender'}`. "
                    f"This is a preliminary local assessment, not a guarantee that the message is legitimate."
                )

        summary_parts.append(dynamic_overview)
        
        # Add detailed metrics header
        if rule_override:
            summary_parts.append(
                "Rule-based security indicators overrode the text model. The model probability is shown separately and should not be read as confidence in the final verdict."
            )
        elif assessment == "SAFE":
            summary_parts.append(f"The local text model classifies this email as **LIKELY SAFE** ({ml_conf:.0%} model probability).")
        elif assessment == "SPAM DETECTED":
            summary_parts.append(f"The local text model flags this email as **SPAM / BULK ADVERTISEMENT** ({ml_conf:.0%} model probability).")
        else:
            summary_parts.append(f"The local text model flags this email as a **POTENTIAL PHISHING THREAT** ({ml_conf:.0%} model probability).")
            
        # 2. Red Flags Present
        flags = heuristics['flags']
        red_flags = []
        
        if flags.get('domain_mismatch'):
            sender = parsed.get('from', '')
            links = heuristics.get('defanged_links', [])
            link_domains = list(set([HeuristicsAnalyzer.get_domain(l['original']) for l in links if HeuristicsAnalyzer.get_domain(l['original'])]))
            domains_str = ", ".join(link_domains[:2])
            red_flags.append(f"**Sender Domain Mismatch**: Sender address `{sender}` does not align with destination domains (`{domains_str}`).")
            
        if flags.get('display_text_mismatch'):
            red_flags.append("**Deceptive Anchor Text**: The text of one or more links attempts to disguise the actual destination domain.")
            
        if flags.get('suspicious_tld'):
            red_flags.append("**Suspicious Top-Level Domain (TLD)**: Contains links pointing to high-risk domains (e.g. `.xyz`, `.top`, `.click`).")
            
        if flags.get('fake_domain_detected'):
            red_flags.append("**Fake / Impersonated Domain**: Contains domains that do not resolve in DNS or suspiciously mimic popular brands.")
            
        if flags.get('urgency_detected'):
            red_flags.append("**Urgency & Deadline Pressure**: Language contains coercive urgency cues designed to force fast actions.")
            
        if flags.get('spam_heuristics'):
            red_flags.append("**Bulk Promotional Content**: Excessive capitalization, currency density, or promotional keywords found.")

        if metadata_features.get('authentication_failure', 0.0) > 0:
            red_flags.append("**Email Authentication Failure**: SPF, DKIM, or DMARC reported a failure or temporary error.")

        if metadata_features.get('dangerous_attachment', 0.0) > 0:
            red_flags.append("**Dangerous Attachment Type**: An executable, script, disk image, or macro-enabled document was attached.")
            
        if ml_pred == 'Malicious':
            red_flags.append(f"**ML Phishing Signature Match**: The TF-IDF text model predicts malicious intent with {ml_conf:.0%} probability.")
        elif ml_pred == 'Spam':
            red_flags.append(f"**ML Spam Pattern Match**: The TF-IDF text model predicts bulk advertising style with {ml_conf:.0%} probability.")
            
        if red_flags:
            summary_parts.append("### ⚠️ Red Flags Present\n" + "\n".join([f"- {flag}" for flag in red_flags]))
        else:
            summary_parts.append("### ⚠️ Red Flags Present\n- No critical threat heuristics or malicious text patterns were triggered.")

        # 3. Legitimate Indicators
        legit_indicators = []
        if not flags.get('domain_mismatch'):
            legit_indicators.append("Sender domain aligns with destination link domains.")
            
        sender_domain = HeuristicsAnalyzer.get_email_domain(parsed.get('from', ''))
        public_providers = {'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'aol.com', 'protonmail.com'}
        
        if sender_domain and any(wd == sender_domain or sender_domain.endswith("." + wd) for wd in self.whitelisted_domains):
            if sender_domain in public_providers:
                # Add a strong warning warning the user about whitelisting generic providers
                legit_indicators.append(
                    f"⚠️ **Generic Domain Whitelist Warning**: Sender domain `{sender_domain}` is whitelisted in settings, "
                    f"but it is a generic public provider. Since anyone can create a free account on public providers, "
                    f"this whitelist alignment is NOT a guarantee of legitimacy and should be treated with high caution."
                )
            else:
                legit_indicators.append(f"Sender domain `{sender_domain}` is whitelisted in settings.")
                
        if not flags.get('urgency_detected'):
            legit_indicators.append("No high-pressure urgency cues detected in content.")
            
        if ml_pred == 'Safe':
            legit_indicators.append(f"ML vocabulary classifier rates this email body as clean.")
            
        # Conflict warnings (e.g. spam/malicious predicted but whitelisted or domain aligns)
        if ml_pred in ('Spam', 'Malicious') and ml_conf > 0.90:
            if not flags.get('domain_mismatch') or (sender_domain and any(wd == sender_domain for wd in self.whitelisted_domains)):
                legit_indicators.append(
                    f"⚠️ **Conflict Alert**: The text classifier is {ml_conf:.0%} confident this matches {ml_pred.lower()} patterns, "
                    f"but the sender domain is whitelisted or aligns with destination links. This discrepancy is typical "
                    f"of hijacked legitimate mailboxes, spoofed routing origins, or automated marketing campaigns."
                )
            
        if legit_indicators:
            summary_parts.append("### ✅ Signs That Could Indicate Legitimacy\n" + "\n".join([f"- {ind}" for ind in legit_indicators]))

        # 3.5 Off-Platform Contacts Section
        contacts = parsed.get('detected_contacts', {})
        detected_phones = contacts.get('phones', [])
        detected_emails = contacts.get('emails', [])
        
        if detected_phones or detected_emails:
            contact_lines = []
            if detected_phones:
                contact_lines.append(f"- **Phone Number(s) Found**: " + ", ".join([f"`{p}`" for p in detected_phones]))
            if detected_emails:
                contact_lines.append(f"- **Alternative Contact Email(s)**: " + ", ".join([f"`{e}`" for e in detected_emails]))
            
            summary_parts.append("### 📞 Off-Platform Contacts Found\n" + "\n".join(contact_lines) + 
                                 "\n\n*⚠️ Warning: Phishers frequently request off-platform communication (alternative phone or email) to bypass corporate email security blocks.*")

        # 4. Actionable Verification Next Steps
        next_steps = []
        if assessment != "SAFE":
            next_steps.append("Do **NOT** click any links or download attachments in this email yet.")
            if detected_phones:
                next_steps.append(f"Do **NOT** call the phone number(s) found in the email (" + ", ".join([f"`{p}`" for p in detected_phones]) + "). Phishers use spoofed support numbers to conduct voice phishing (vishing) scams.")
            next_steps.append("Find the organization independently using a trusted bookmark, known phone number, or separately located official website; do not trust the sender domain as proof of identity.")
            next_steps.append("Forward this email to your security operations team or email provider's abuse desk.")
        else:
            next_steps.append("The email appears clean, but always exercise caution before downloading unexpected attachments.")
            
        summary_parts.append("### 🔒 How to Verify Safely\n" + "\n".join([f"- {step}" for step in next_steps]))
        
        return "\n\n".join(summary_parts)

    def analyze_email(self, raw_content):
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise ValueError("Email content is empty")
        parsed = EmailParser.parse_raw_email(raw_content)
        analysis_parsed = dict(parsed)
        analysis_parsed['body_text'] = parsed.get('analysis_text', parsed['body_text'])
        
        # Extract off-platform contacts (phones and alternative emails)
        body_and_subject = parsed['subject'] + "\n" + analysis_parsed['body_text']
        phone_pattern = re.compile(r'\b(?:\+?1[-. ]?)?\(?[2-9]\d{2}\)?[-. ]?\d{3}[-. ]?\d{4}\b')
        phones = list(set(phone_pattern.findall(body_and_subject)))
        
        email_pattern = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
        all_found_emails = email_pattern.findall(body_and_subject)
        
        sender_email_only = ""
        if '@' in parsed['from']:
            sender_parts = re.search(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', parsed['from'])
            if sender_parts:
                sender_email_only = sender_parts.group(0).lower()
                
        distinct_emails = list(set([
            e.lower() for e in all_found_emails if e.lower() != sender_email_only
        ]))
        
        parsed['detected_contacts'] = {
            'phones': phones,
            'emails': distinct_emails
        }
        
        # Get sender geographic routing origin early to avoid UnboundLocalError
        origin_data = EmailFeatureExtractor.get_email_origin(raw_content)
        
        # Check if sender domain is whitelisted
        sender_domain = HeuristicsAnalyzer.get_email_domain(parsed['from'])
        is_sender_whitelisted = False
        for wd in self.whitelisted_domains:
            if sender_domain == wd or sender_domain.endswith("." + wd):
                is_sender_whitelisted = True
                break
                
        heuristics_results = HeuristicsAnalyzer.analyze(
            analysis_parsed, is_sender_whitelisted=is_sender_whitelisted
        )
        
        full_text = parsed['subject'] + "\n" + analysis_parsed['body_text']
        
        # Extract metadata mismatch features
        metadata_features = EmailFeatureExtractor.extract_features(
            raw_content, analysis_parsed, heuristics_results, origin_data=origin_data
        )
        
        # Use upgraded Hybrid Phishing Classifier (Ensemble)
        ml_pred, ml_conf, ml_probs = self.hybrid_classifier.predict(full_text, metadata_features)
        
        reasons = list(heuristics_results['reasons'])
        
        # Append metadata indicator findings to reasons
        if metadata_features.get('display_brand_mismatch', 0.0) > 0:
            reasons.append("Sender display name brand spoofing detected")
        if metadata_features.get('reply_to_mismatch', 0.0) > 0:
            reasons.append("Reply-To header domain mismatch detected")
        if metadata_features.get('authentication_failure', 0.0) > 0:
            reasons.append("SPF, DKIM, or DMARC authentication reported a failure")
        if metadata_features.get('dangerous_attachment', 0.0) > 0:
            reasons.append("Dangerous executable, script, disk image, or macro-enabled attachment detected")

        flags = heuristics_results['flags']
        hard_rule = bool(
            flags.get('display_text_mismatch')
            or flags.get('fake_domain_detected')
            or flags.get('univ_scam_detected')
            or metadata_features.get('display_brand_mismatch', 0.0) > 0
            or metadata_features.get('dangerous_attachment', 0.0) > 0
            or (
                metadata_features.get('authentication_failure', 0.0) >= 1.0
                and (flags.get('domain_mismatch') or flags.get('urgency_detected'))
            )
        )
        medium_signals = sum(bool(value) for value in (
            flags.get('domain_mismatch'),
            flags.get('suspicious_tld'),
            flags.get('urgency_detected'),
            metadata_features.get('reply_to_mismatch', 0.0) > 0,
            metadata_features.get('authentication_failure', 0.0) > 0,
        ))
        combined_rule = medium_signals >= 2 and bool(
            flags.get('domain_mismatch')
            or flags.get('suspicious_tld')
            or metadata_features.get('reply_to_mismatch', 0.0) > 0
        )

        rule_override = False
        if hard_rule or combined_rule:
            assessment = "POTENTIAL PHISHING"
            rule_override = ml_pred != "Malicious"
        elif ml_pred == "Malicious":
            reasons.append(f"Local text model predicts malicious intent ({ml_conf:.0%} probability)")
            assessment = "POTENTIAL PHISHING"
        elif ml_pred == "Spam":
            reasons.append(f"Local text model predicts bulk marketing/spam ({ml_conf:.0%} probability)")
            assessment = "SPAM DETECTED"
        elif flags.get('spam_heuristics'):
            reasons.append("Promotional spam rules overrode the text model")
            assessment = "SPAM DETECTED"
            rule_override = True
        else:
            assessment = "SAFE"

        display_class = {
            "POTENTIAL PHISHING": "Malicious",
            "SPAM DETECTED": "Spam",
            "SAFE": "Safe",
        }[assessment]
        overall_confidence = None if rule_override else ml_probs[display_class]

        text_risk_score = 1.0 - ml_probs.get("Safe", 0.0)
        risk_score = text_risk_score
        if assessment == "POTENTIAL PHISHING" and rule_override:
            risk_score = max(risk_score, 0.86 if hard_rule else 0.72)
        elif assessment == "SPAM DETECTED" and rule_override:
            risk_score = max(risk_score, 0.60)
                
        # Perform historical log threat cross-referencing
        similarities = self.cross_reference_logs(parsed['from'], parsed['links'], parsed['attachments'])
        
        # Compile dynamic forensic personalized summary
        summary = self.generate_personalized_summary(
            analysis_parsed, heuristics_results, ml_pred, ml_conf, ml_probs, assessment,
            metadata_features=metadata_features, rule_override=rule_override
        )
        
        # Compute dynamic visual threat index (phishing prob + spam prob)
        gauge_score = text_risk_score
                
        return {
            'metadata': {
                'subject': parsed['subject'],
                'from': parsed['from'],
                'to': parsed['to'],
                'date': parsed['date'],
                'body_text': parsed['body_text'],
                'analysis_text': parsed.get('analysis_text', parsed['body_text']),
                'body_html': parsed['body_html']
            },
            'heuristics': {
                'flags': heuristics_results['flags'],
                'defanged_links': heuristics_results['defanged_links'],
                'sender_domain': heuristics_results['sender_domain'],
                'is_whitelisted': is_sender_whitelisted
            },
            'origin': origin_data,
            'contacts': parsed['detected_contacts'],
            'metadata_features': metadata_features,
            'attachments': parsed['attachments'],
            'ml': {
                'prediction': ml_pred,
                'confidence': ml_conf,
                'score': gauge_score,
                'probabilities': ml_probs
            },
            'assessment': assessment,
            'confidence': overall_confidence,
            'risk_score': risk_score,
            'assessment_basis': 'security_rules' if rule_override else 'text_model',
            'reasons': reasons,
            'similarities': similarities,
            'summary': summary
        }

    def log_feedback(self, email_metadata, prediction, confidence, human_verdict):
        file_exists = os.path.exists(self.feedback_csv_path)
        
        # Access control: If creating the feedback file for the first time, set local 0o600 permissions
        try:
            if not file_exists:
                # Open with fd to enforce permission flags at creation time
                flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL
                mode = 0o600
                fd = os.open(self.feedback_csv_path, flags, mode)
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    pass
                file_exists = True
            elif hasattr(os, 'chmod'):
                os.chmod(self.feedback_csv_path, 0o600)
        except Exception:
            pass

        try:
            # Data Minimization: Store only safe metadata hashes for attachments
            minimized_attachments = []
            for att in email_metadata.get('attachments', []):
                if not isinstance(att, dict):
                    continue
                minimized_attachments.append({
                    'filename_hash': hashlib.sha256(str(att.get('filename', '')).encode('utf-8')).hexdigest()[:16],
                    'sha256': str(att.get('sha256', ''))[:128],
                    'size': max(0, int(att.get('size', 0))) if str(att.get('size', 0)).isdigit() else 0
                })

            minimized_links = []
            for link in email_metadata.get('defanged_links', []):
                if not isinstance(link, dict):
                    continue
                minimized_links.append({
                    'original': str(link.get('original', ''))[:4096],
                    'defanged': str(link.get('defanged', ''))[:4096],
                    'anchor': str(link.get('anchor', ''))[:2000],
                })

            feedback_body = str(
                email_metadata.get('analysis_text')
                or email_metadata.get('body_text', '')
            )[:1_000_000]

            with open(self.feedback_csv_path, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                if not file_exists or os.path.getsize(self.feedback_csv_path) == 0:
                    writer.writerow([
                        'timestamp', 'subject', 'from', 'body_text', 
                        'assessment_prediction', 'assessment_confidence', 'human_verdict',
                        'defanged_links', 'attachments'
                    ])
                
                writer.writerow([
                    datetime.now().isoformat(),
                    str(email_metadata.get('subject', ''))[:10_000],
                    str(email_metadata.get('from', ''))[:10_000],
                    feedback_body.replace('\n', ' [NEWLINE] '),
                    prediction,
                    f"{confidence:.4f}",
                    human_verdict,
                    json.dumps(minimized_links),
                    json.dumps(minimized_attachments)
                ])
            return True
        except Exception:
            return False

    def retrain_model(self):
        seed_emails, seed_labels = get_seed_dataset()
        seed_hash = self.classifier.calculate_dataset_hash(seed_emails, seed_labels)
        # If there is feedback, blend it with seed data
        if os.path.exists(self.feedback_csv_path):
            result = self.classifier.train_on_feedback(
                self.feedback_csv_path, self.model_path, seed_emails, seed_labels
            )
            if result:
                return True
        # Fallback: retrain on seed data alone (no feedback yet)
        self.classifier.train(seed_emails, seed_labels)
        self.classifier.seed_dataset_hash = seed_hash
        self.classifier.save(self.model_path)
        return True

    def take_screenshot(self, url):
        """Attempts to open the URL in a headless browser via Playwright and capture a screenshot."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {
                'status': 'error',
                'message': 'Playwright library is not installed. To run offline previews, run: pip install playwright && playwright install chromium'
            }
            
        import base64
        
        if not _is_safe_destination_url(url):
            return {
                'status': 'error',
                'message': 'Navigation to local intranet, private subnets, or loopback addresses is restricted for security.'
            }

        # Un-defang the URL (restore protocols and dots)
        real_url = url.strip()
        if real_url.lower().startswith("hxxps://"):
            real_url = "https://" + real_url[8:]
        elif real_url.lower().startswith("hxxp://"):
            real_url = "http://" + real_url[7:]
        real_url = real_url.replace("[.]", ".")
        
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=[
                        '--disable-gpu',
                        '--disable-dev-shm-usage',
                        '--block-new-web-contents',
                        '--mute-audio',
                        '--js-flags=--max-old-space-size=512' # Resource constraint: limit JS heap to 512MB to prevent DoS memory leaks on host OS
                    ]
                )
                context = browser.new_context(
                    viewport={'width': 1280, 'height': 800},
                    ignore_https_errors=True,
                    accept_downloads=False,
                    service_workers='block',
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
                    locale='en-US',
                    timezone_id='America/New_York'
                )
                context.grant_permissions([])
                _install_context_network_guards(context)
                page = context.new_page()
                page.on('popup', lambda popup: popup.close())
                
                # Apply runtime antidetect js scripts to override navigator.webdriver parameters
                page.add_init_script("""
                    Object.defineProperty(navigator, 'webdriver', {
                        get: () => undefined
                    });
                    window.chrome = {
                        runtime: {}
                    };
                """)
                
                # Navigate with a strict 7-second timeout
                page.goto(real_url, timeout=7000, wait_until="load")
                
                # Take flat PNG screenshot
                screenshot_bytes = page.screenshot(type="png")
                browser.close()
                
                encoded = base64.b64encode(screenshot_bytes).decode('utf-8')
                return {
                    'status': 'success',
                    'image': f"data:image/png;base64,{encoded}"
                }
        except Exception as e:
            return {
                'status': 'error',
                'message': f"Sandbox browser failed to capture site: {str(e)}"
            }

    # ------------------------------------------------------------------
    # Persistent Live Sandbox methods
    # ------------------------------------------------------------------

    def start_sandbox(self, url):
        """Launch a persistent headless browser, navigate to url, return first screenshot."""
        global _sandbox_pw, _sandbox_browser, _sandbox_page, _sandbox_current_url
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {'status': 'error', 'message': 'Playwright is not installed. Run: pip install playwright && playwright install chromium'}

        # Network Restrictions: Block requests pointing to internal network loopback or local subnet
        if not _is_safe_destination_url(url):
            return {'status': 'error', 'message': 'Navigation to local intranet, private subnets, or loopback addresses is restricted for security.'}
        real_url = _undefang_url(url)

        with _sandbox_lock:
            # Close any existing session first
            self._stop_sandbox_internal()
            try:
                _sandbox_pw = sync_playwright().start()
                # Isolated Execution: Ensure Chromium Sandbox is fully active (do NOT use --no-sandbox)
                _sandbox_browser = _sandbox_pw.chromium.launch(
                    headless=True,
                    args=[
                        '--disable-gpu',
                        '--disable-dev-shm-usage',
                        '--block-new-web-contents', # Prevent popups / tabs escape
                        '--mute-audio',
                        '--js-flags=--max-old-space-size=512' # Resource constraint: limit JS heap to 512MB to prevent DoS memory leaks on host OS
                    ]
                )
                
                # Create a completely isolated browser context with zero permissions granted
                # Hardened Stealth: Supply a normal Windows Desktop User-Agent and standard locales to prevent headless detection (Cloudflare / CAPTCHAs)
                context = _sandbox_browser.new_context(
                    viewport={'width': 1280, 'height': 800},
                    ignore_https_errors=True,
                    accept_downloads=False,
                    service_workers='block',
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
                    locale='en-US',
                    timezone_id='America/New_York'
                )
                
                # Prevent geolocation, notification, and microphone permissions
                context.grant_permissions([])
                _install_context_network_guards(context)
                
                _sandbox_page = context.new_page()
                _sandbox_page.on('popup', lambda popup: popup.close())
                
                # Apply runtime antidetect js scripts to override navigator.webdriver parameters
                _sandbox_page.add_init_script("""
                    Object.defineProperty(navigator, 'webdriver', {
                        get: () => undefined
                    });
                    window.chrome = {
                        runtime: {}
                    };
                """)
                
                _sandbox_page.goto(real_url, timeout=15000, wait_until='domcontentloaded')
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                self._stop_sandbox_internal()
                return {'status': 'error', 'message': f'Sandbox start failed: {str(e)}'}

    def click_sandbox(self, x_pct, y_pct):
        """Click at percentage coordinates in the live browser, return new screenshot."""
        global _sandbox_current_url
        with _sandbox_lock:
            if _sandbox_page is None:
                return {'status': 'error', 'message': 'No active sandbox session.'}
            try:
                # Playwright's sync_api object requires commands to be issued from the thread that launched it.
                # Since Flask requests can run on different threads, we check or process within thread boundaries.
                x = max(0, int(1280 * x_pct))
                y = max(0, int(800 * y_pct))
                _sandbox_page.mouse.click(x, y)
                _sandbox_page.wait_for_timeout(1000)
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                # Thread mismatch fallback: if current thread cannot call active instance directly, attempt via javascript injection fallback or catch it
                err_msg = str(e)
                if "different thread" in err_msg:
                    # Let client know we need to restart/resume session on the current active thread context
                    return {'status': 'error', 'message': 'Sandbox thread boundary interrupted. Please close the preview and reopen it.'}
                return {'status': 'error', 'message': f'Click failed: {err_msg}'}

    def type_sandbox(self, text):
        """Type text into the active focused element in the live browser."""
        global _sandbox_current_url
        with _sandbox_lock:
            if _sandbox_page is None:
                return {'status': 'error', 'message': 'No active sandbox session.'}
            try:
                _sandbox_page.keyboard.type(text, delay=30)
                _sandbox_page.wait_for_timeout(500)
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                err_msg = str(e)
                if "different thread" in err_msg:
                    return {'status': 'error', 'message': 'Sandbox thread boundary interrupted. Please close the preview and reopen it.'}
                return {'status': 'error', 'message': f'Type failed: {err_msg}'}

    def key_sandbox(self, key):
        """Press a special key (e.g. Enter, Backspace, Tab, Escape) in the live browser."""
        global _sandbox_current_url
        with _sandbox_lock:
            if _sandbox_page is None:
                return {'status': 'error', 'message': 'No active sandbox session.'}
            try:
                _sandbox_page.keyboard.press(key)
                _sandbox_page.wait_for_timeout(1000)
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                err_msg = str(e)
                if "different thread" in err_msg:
                    return {'status': 'error', 'message': 'Sandbox thread boundary interrupted. Please close the preview and reopen it.'}
                return {'status': 'error', 'message': f'Key press failed: {err_msg}'}

    def navigate_sandbox(self, url):
        """Navigate the live browser to a new URL, return updated screenshot."""
        global _sandbox_current_url
        with _sandbox_lock:
            if _sandbox_page is None:
                return {'status': 'error', 'message': 'No active sandbox session.'}
            try:
                real_url = _undefang_url(url)
                if not real_url.startswith('http'):
                    real_url = 'https://' + real_url
                
                # Network Restrictions: Block requests pointing to internal network loopback or local subnet
                if not _is_safe_destination_url(url):
                    return {'status': 'error', 'message': 'Navigation to local intranet, private subnets, or loopback addresses is restricted for security.'}
                
                _sandbox_page.goto(real_url, timeout=15000, wait_until='domcontentloaded')
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                return {'status': 'error', 'message': f'Navigate failed: {str(e)}'}

    def scroll_sandbox(self, direction):
        """Scroll the sandbox window up or down, return updated screenshot."""
        global _sandbox_current_url
        with _sandbox_lock:
            if _sandbox_page is None:
                return {'status': 'error', 'message': 'No active sandbox session.'}
            try:
                # Scroll by viewport height increments (e.g. 500px)
                scroll_y = 500 if direction == 'down' else -500
                _sandbox_page.evaluate(f"window.scrollBy({{ top: {scroll_y}, behavior: 'auto' }})")
                _sandbox_page.wait_for_timeout(400)
                _sandbox_current_url = _sandbox_page.url
                return {'status': 'success', 'image': _sandbox_screenshot(), 'current_url': _sandbox_current_url}
            except Exception as e:
                err_msg = str(e)
                if "different thread" in err_msg:
                    return {'status': 'error', 'message': 'Sandbox thread boundary interrupted. Please close the preview and reopen it.'}
                return {'status': 'error', 'message': f'Scroll failed: {err_msg}'}

    def stop_sandbox(self):
        """Terminate the live browser session and release resources."""
        with _sandbox_lock:
            self._stop_sandbox_internal()
        return {'status': 'success'}

    def _stop_sandbox_internal(self):
        """Internal helper: close browser without acquiring the lock (must be called within lock)."""
        global _sandbox_pw, _sandbox_browser, _sandbox_page, _sandbox_current_url
        try:
            if _sandbox_browser:
                _sandbox_browser.close()
        except Exception:
            pass
        try:
            if _sandbox_pw:
                _sandbox_pw.stop()
        except Exception:
            pass
        _sandbox_browser = None
        _sandbox_page = None
        _sandbox_pw = None
        _sandbox_current_url = ''

    def trace_link_redirects(self, defanged_url):
        """
        Launches a headless browser to follow all redirects for a defanged URL.
        Returns a dictionary containing redirect chain, title, final screenshot, and secondary links.
        """
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return {
                'status': 'error',
                'message': 'Playwright is not installed.'
            }

        real_url = _undefang_url(defanged_url)
        lower_url = real_url.lower()
        
        # Block intranet/localhost
        if not _is_safe_destination_url(defanged_url):
            return {
                'status': 'error',
                'message': 'Navigation to local intranet, private subnets, or loopback addresses is restricted for security.'
            }

        navigated_urls = [real_url]
        
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=[
                        '--disable-gpu',
                        '--disable-dev-shm-usage',
                        '--block-new-web-contents',
                        '--mute-audio',
                        '--js-flags=--max-old-space-size=512' # Resource constraint: limit JS heap to 512MB to prevent DoS memory leaks on host OS
                    ]
                )
                context = browser.new_context(
                    viewport={'width': 1280, 'height': 800},
                    ignore_https_errors=True,
                    accept_downloads=False,
                    service_workers='block',
                    user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
                    locale='en-US',
                    timezone_id='America/New_York'
                )
                context.grant_permissions([])
                _install_context_network_guards(context)
                page = context.new_page()
                page.on('popup', lambda popup: popup.close())
                
                # Apply runtime antidetect js scripts to override navigator.webdriver parameters
                page.add_init_script("""
                    Object.defineProperty(navigator, 'webdriver', {
                        get: () => undefined
                    });
                    window.chrome = {
                        runtime: {}
                    };
                """)
                
                # Listen to frame navigated events to build our redirect chain
                def handle_frame_navigated(frame):
                    if frame == page.main_frame:
                        current = frame.url
                        if current and current not in navigated_urls:
                            navigated_urls.append(current)

                page.on("framenavigated", handle_frame_navigated)
                
                # Visit the page
                try:
                    page.goto(real_url, timeout=20000, wait_until='load')
                    page.wait_for_timeout(2000) # give a little time for JS redirects if any
                except Exception as goto_err:
                    # If it's just a timeout or load error but we succeeded in loading some frame, proceed rather than throwing error
                    if not navigated_urls or len(navigated_urls) <= 1:
                        raise goto_err
                    page.wait_for_timeout(1000)
                
                final_url = page.url
                title = page.title() or "No Title"
                
                # screenshot
                screenshot_bytes = page.screenshot(type='png')
                encoded_screenshot = base64.b64encode(screenshot_bytes).decode('utf-8')
                
                # extract links
                raw_links = page.locator("a").evaluate_all(
                    "nodes => nodes.map(node => ({ href: node.getAttribute('href'), text: node.innerText }))"
                )
                
                # close browser
                browser.close()
                
            # Filter and defang secondary links
            secondary_links = []
            seen_secondary = set()
            for rl in raw_links:
                href = rl.get('href')
                if href:
                    href = href.strip()
                    # Resolve relative links (using final_url)
                    from urllib.parse import urljoin
                    full_href = urljoin(final_url, href)
                    # Keep only HTTP(S) links
                    if full_href.lower().startswith(('http://', 'https://')):
                        defanged_href = defang_url(full_href)
                        if defanged_href not in seen_secondary:
                            seen_secondary.add(defanged_href)
                            secondary_links.append({
                                'original': full_href,
                                'defanged': defanged_href,
                                'anchor': rl.get('text', '').strip() or 'Link'
                            })
            
            # Format the redirect chain: all elements in navigated_urls
            # We defang each step in the chain
            defanged_chain = [defang_url(url) for url in navigated_urls]
            
            return {
                'status': 'success',
                'original_url': defang_url(real_url),
                'final_url': defang_url(final_url),
                'redirect_chain': defanged_chain,
                'title': title,
                'screenshot': f"data:image/png;base64,{encoded_screenshot}",
                'secondary_links': secondary_links[:50] # cap at 50 links
            }
            
        except Exception as e:
            return {
                'status': 'error',
                'message': f"Link trace failed: {str(e)}"
            }
