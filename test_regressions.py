import os
import csv
import inspect
import io
import json
import threading
import time
import shutil
import tempfile
import unittest
from unittest.mock import patch

from analyzer import EmailAnalyzer, _install_context_network_guards
from models.classifier import NaiveBayesClassifier
from data.download_and_train import stream_ceas_sample
from utils.heuristics import HeuristicsAnalyzer
import utils.heuristics as heuristics_module
from utils.parser import EmailParser
import web_app as web_module
from web_app import app


class ParserAndDetectionRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model_dir = tempfile.mkdtemp(prefix="email-assessor-tests-")
        cls.analyzer = EmailAnalyzer(model_dir=cls.model_dir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.model_dir, ignore_errors=True)

    def test_normal_scan_skips_dns_and_does_not_claim_missing_sender_alignment(self):
        with patch.dict(os.environ, {"EMAIL_ASSESSOR_DNS": "0"}), \
             patch("utils.heuristics.resolve_domains") as lookup:
            result = self.analyzer.analyze_email("https://example.org/path")
        lookup.assert_not_called()
        self.assertEqual(result["heuristics"]["defanged_links"][0]["original"], "https://example.org/path")
        self.assertNotIn("Sender domain aligns", result["summary"])

    def test_unresolved_sender_is_not_automatically_an_impersonation(self):
        with patch.dict(os.environ, {"EMAIL_ASSESSOR_DNS": "1"}), \
             patch("utils.heuristics.resolve_domains", return_value={"example.com": True, "mail.example.org": False}):
            result = self.analyzer.analyze_email("From: Pat <pat@mail.example.org>\n\nMeeting tomorrow")
        self.assertTrue(result["heuristics"]["flags"]["unresolved_domain"])
        self.assertFalse(result["heuristics"]["flags"]["fake_domain_detected"])

    def test_weak_spam_signals_do_not_override_alone(self):
        for subject, body in [("Project", "Discuss the promotion with Pat"),
                              ("MEETING", "See you tomorrow"), ("Notes", "Unsubscribe")]:
            result = heuristics_module.HeuristicsAnalyzer.analyze(
                {"from": "", "links": [], "subject": subject, "body_text": body})
            self.assertFalse(result["flags"]["spam_heuristics"])
        self.assertIsNone(heuristics_module.is_lookalike_domain("ox.ac.uk"))
        self.assertIsNone(heuristics_module.is_lookalike_domain("hr.org"))
        self.assertTrue(heuristics_module.is_lookalike_domain("paypa1.com"))

    def test_repeated_destination_preserves_deceptive_second_label(self):
        result = self.analyzer.analyze_email(
            'Content-Type: text/html\n\n<a href="https://example.org">Details</a>'
            '<a href="https://example.org">https://example.net</a>')
        self.assertTrue(result["heuristics"]["flags"]["display_text_mismatch"])
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_embedded_password_field_survives_as_evidence_only(self):
        result = self.analyzer.analyze_email(
            'Content-Type: text/html\n\n<p>Agenda for tomorrow</p><input type="PASSWORD">')
        self.assertTrue(result["heuristics"]["flags"]["password_field"])
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")
        self.assertGreaterEqual(result["risk_score"], 0.86)
        self.assertNotIn("<input", result["metadata"]["body_html"])

    def test_incomplete_inspection_does_not_return_a_verdict(self):
        for raw in ("From: person@example.org\n\n", "a" * 250001,
                    "\n".join(f"https://example.org/{n}" for n in range(101))):
            with self.assertRaises(ValueError):
                self.analyzer.analyze_email(raw)

    def test_startup_ignores_writable_model_cache(self):
        with tempfile.TemporaryDirectory() as folder, patch("models.classifier.joblib.load") as load:
            with open(os.path.join(folder, "model_state.joblib"), "wb") as cache:
                cache.write(b"untrusted cache")
            analyzer = EmailAnalyzer(model_dir=folder)
            load.assert_not_called()
            self.assertIsNotNone(analyzer.classifier.pipeline)

    def test_windows_shortcut_with_trailing_dot_is_flagged(self):
        result = self.analyzer.analyze_email(
            'Content-Disposition: attachment; filename="report.url."\n\ncontent')
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")
        self.assertTrue(result["metadata_features"]["dangerous_attachment"])

    def test_single_part_image_attachment_is_hashed(self):
        parsed = EmailParser.parse_raw_email(
            "From: sender@example.com\n"
            "Content-Type: image/png\n"
            "Content-Disposition: attachment; filename=\"pixel.png\"\n"
            "Content-Transfer-Encoding: base64\n\n"
            "aGVsbG8="
        )

        self.assertEqual(len(parsed["attachments"]), 1)
        self.assertEqual(parsed["attachments"][0]["filename"], "pixel.png")
        self.assertEqual(parsed["attachments"][0]["size"], 5)
        self.assertEqual(len(parsed["attachments"][0]["sha256"]), 64)

    def test_html_only_email_is_visible_to_detection_and_preview_is_inert(self):
        raw = (
            "From: Security <security@paypal.com>\n"
            "Subject: Account notice\n"
            "MIME-Version: 1.0\n"
            "Content-Type: text/html; charset=utf-8\n\n"
            "<html><body><script>alert(1)</script>"
            "<p>URGENT: verify your account immediately.</p>"
            "<a href=\"https://paypa1-login.xyz/verify\">paypal.com</a>"
            "<img src=\"https://tracker.invalid/pixel.png\" onerror=\"alert(2)\">"
            "<svg><a xlink:href=\"https://tracker.invalid/svg\">tracked</a></svg>"
            "<img src=\"data:image/png;base64,aGVsbG8=\"></body></html>"
        )

        with patch(
            "utils.heuristics.resolve_domains",
            return_value={"example.com": True},
        ):
            result = self.analyzer.analyze_email(raw)

        self.assertIn("verify your account", result["metadata"]["body_text"].lower())
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")
        preview = result["metadata"]["body_html"].lower()
        self.assertNotIn("<script", preview)
        self.assertNotIn("tracker.invalid", preview)
        self.assertNotIn("onerror", preview)
        self.assertNotIn("href=", preview)
        self.assertIn("data:image/png;base64", preview)

    def test_sanitized_form_keeps_visible_evidence_but_removes_behavior(self):
        raw = (
            'From: alerts@example.com\r\n'
            'Subject: Review required\r\n'
            'MIME-Version: 1.0\r\n'
            'Content-Type: text/html; charset=utf-8\r\n\r\n'
            '<form action="https://evil.example/collect">'
            '<p>Verify your account immediately</p>'
            '<a href="https://evil.example/login">Open account</a>'
            '</form>'
        )
        parsed = EmailParser.parse_raw_email(raw)
        preview = parsed['body_html'].lower()

        self.assertIn('verify your account immediately', preview)
        self.assertIn('open account', preview)
        self.assertNotIn('<form', preview)
        self.assertNotIn('href=', preview)
        self.assertNotIn('action=', preview)

    def test_malicious_html_alternative_cannot_hide_behind_benign_plain_text(self):
        raw = (
            "From: Teammate <teammate@example.com>\n"
            "Subject: Project update\n"
            "MIME-Version: 1.0\n"
            "Content-Type: multipart/alternative; boundary=alt\n\n"
            "--alt\nContent-Type: text/plain; charset=utf-8\n\n"
            "Project meeting tomorrow.\n"
            "--alt\nContent-Type: text/html; charset=utf-8\n\n"
            "<p>URGENT SECURITY ALERT: Your account is suspended. "
            "Verify credentials and reset your password immediately.</p>\n"
            "--alt--"
        )

        result = self.analyzer.analyze_email(raw)

        self.assertEqual(result["metadata"]["body_text"].strip(), "Project meeting tomorrow.")
        self.assertIn("verify credentials", result["metadata"]["analysis_text"].lower())
        self.assertTrue(result["heuristics"]["flags"]["urgency_detected"])
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

        with tempfile.TemporaryDirectory(prefix="email-feedback-text-") as feedback_dir:
            original_path = self.analyzer.feedback_csv_path
            self.analyzer.feedback_csv_path = os.path.join(feedback_dir, "feedback.csv")
            try:
                feedback_metadata = {**result["metadata"]}
                self.assertTrue(self.analyzer.log_feedback(
                    feedback_metadata,
                    "Malicious",
                    result["risk_score"],
                    "Safe",
                ))
                with open(self.analyzer.feedback_csv_path, encoding="utf-8") as feedback_file:
                    logged = next(csv.DictReader(feedback_file))
                self.assertIn("verify credentials", logged["body_text"].lower())
            finally:
                self.analyzer.feedback_csv_path = original_path

    def test_dangerous_attachment_overrides_benign_text_prediction(self):
        raw = (
            "From: Coworker <coworker@example.com>\n"
            "Subject: Meeting notes\n"
            "Content-Type: application/octet-stream\n"
            "Content-Disposition: attachment; filename=\"notes.exe\"\n"
            "Content-Transfer-Encoding: base64\n\n"
            "TVqQAAMAAAAEAAAA"
        )

        result = self.analyzer.analyze_email(raw)

        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")
        self.assertEqual(result["metadata_features"]["dangerous_attachment"], 1.0)
        self.assertEqual(result["assessment_basis"], "security_rules")

    def test_encoded_attachment_name_and_invalid_charset_are_safe_to_parse(self):
        raw = (
            "From: Coworker <coworker@example.com>\n"
            "Subject: =?x-invalid?b?SGVsbG8=?=\n"
            "Content-Type: application/octet-stream\n"
            "Content-Disposition: attachment; filename=\"=?utf-8?b?bm90ZXMuZXhl?=\"\n"
            "Content-Transfer-Encoding: base64\n\n"
            "TVqQAAMAAAAEAAAA"
        )

        result = self.analyzer.analyze_email(raw)

        self.assertEqual(result["metadata"]["subject"], "Hello")
        self.assertEqual(result["attachments"][0]["filename"], "notes.exe")
        self.assertEqual(result["metadata_features"]["dangerous_attachment"], 1.0)
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_executable_mime_without_filename_is_dangerous(self):
        raw = (
            "From: Coworker <coworker@example.com>\n"
            "Subject: File\n"
            "Content-Type: application/vnd.microsoft.portable-executable\n"
            "Content-Disposition: attachment\n"
            "Content-Transfer-Encoding: base64\n\n"
            "aGVsbG8="
        )

        result = self.analyzer.analyze_email(raw)

        self.assertEqual(result["attachments"][0]["content_type"], "application/vnd.microsoft.portable-executable")
        self.assertFalse(result["attachments"][0]["executable_magic"])
        self.assertEqual(result["metadata_features"]["dangerous_attachment"], 1.0)
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_executable_magic_is_dangerous_with_generic_mime(self):
        raw = (
            "From: Coworker <coworker@example.com>\n"
            "Subject: File\n"
            "Content-Type: application/octet-stream\n"
            "Content-Disposition: attachment\n"
            "Content-Transfer-Encoding: base64\n\n"
            "TVqQAAMAAAAEAAAA"
        )

        result = self.analyzer.analyze_email(raw)

        self.assertTrue(result["attachments"][0]["executable_magic"])
        self.assertEqual(result["metadata_features"]["dangerous_attachment"], 1.0)
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_macro_enabled_office_mime_without_filename_is_dangerous(self):
        raw = (
            "From: Coworker <coworker@example.com>\n"
            "Subject: Report\n"
            "Content-Type: application/vnd.ms-word.document.macroEnabled.12\n"
            "Content-Disposition: attachment\n"
            "Content-Transfer-Encoding: base64\n\n"
            "UEsDBAoAAAAA"
        )

        result = self.analyzer.analyze_email(raw)

        self.assertEqual(result["metadata_features"]["dangerous_attachment"], 1.0)
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_encoded_brand_display_name_is_checked(self):
        raw = (
            "From: =?UTF-8?B?UGF5UGFsIFN1cHBvcnQ=?= <fraud@gmail.com>\n"
            "To: =?UTF-8?B?Q3VzdG9tZXI=?= <person@example.com>\n"
            "Subject: Hello\n\n"
            "A routine message."
        )

        result = self.analyzer.analyze_email(raw)

        self.assertIn("PayPal Support", result["metadata"]["from"])
        self.assertIn("Customer", result["metadata"]["to"])
        self.assertEqual(result["metadata_features"]["display_brand_mismatch"], 1.0)
        self.assertEqual(result["assessment"], "POTENTIAL PHISHING")

    def test_unseen_benign_vocabulary_does_not_collapse_to_spam(self):
        result = self.analyzer.analyze_email(
            "From: Friend <friend@example.com>\n"
            "Subject: Weekend plans\n\n"
            "Quokka zephyr xylophone picnic tomorrow"
        )

        self.assertEqual(result["assessment"], "SAFE")
        self.assertNotEqual(result["ml"]["prediction"], "Spam")
        self.assertLess(result["ml"]["probabilities"]["Spam"], 0.5)

    def test_curated_spam_expansion_generalizes_to_unseen_promotions(self):
        spam_holdout = [
            (
                "Advertise in the annual supplier directory",
                "Reserve a featured company listing in our buyer guide. Advertising "
                "packages include category placement and a sponsored newsletter mention.",
            ),
            (
                "A simpler payroll platform for your team",
                "See a complimentary product demonstration and ask our sales representative "
                "for introductory business pricing.",
            ),
            (
                "Save on your first pet food subscription box",
                "New subscribers receive twenty five percent off recurring pet food and "
                "treat deliveries. The plan renews monthly until canceled.",
            ),
            (
                "Comedy club ticket promotion this weekend",
                "Mailing-list readers can purchase two tickets for the price of one on "
                "selected performances. Venue fees and availability restrictions apply.",
            ),
            (
                "Wholesale promotional products catalog",
                "Browse volume pricing for branded pens, tote bags, drinkware, and event "
                "giveaways. Ask the sales desk to mail samples.",
            ),
            (
                "Local storage unit move-in discount",
                "Rent an eligible storage unit this month and receive the advertised "
                "introductory rate. Administration fees and minimum terms may apply.",
            ),
        ]

        predictions = [
            self.analyzer.classifier.predict(subject + "\n" + body)[0]
            for subject, body in spam_holdout
        ]

        self.assertEqual(predictions, ["Spam"] * len(spam_holdout))

    def test_domain_alignment_uses_dns_label_boundaries(self):
        email_data = {
            "subject": "Hello",
            "from": "Support <support@paypal.com>",
            "body_text": "Click here.",
            "links": [
                {
                    "url": "https://notpaypal.com/help",
                    "anchor_text": "Click here.",
                    "source": "html",
                }
            ],
        }

        with patch(
            "utils.heuristics.resolve_domains",
            return_value={"example.com": True},
        ):
            result = HeuristicsAnalyzer.analyze(email_data)

        self.assertTrue(result["flags"]["domain_mismatch"])
        self.assertFalse(result["flags"]["display_text_mismatch"])

    def test_whitelist_domains_are_canonicalized(self):
        self.assertEqual(
            self.analyzer._normalize_domain("  BÜCHER.Example. "),
            "xn--bcher-kva.example",
        )
        self.assertEqual(self.analyzer._normalize_domain(".example.com"), "")
        self.assertEqual(self.analyzer._normalize_domain("https://example.com"), "")

    def test_whitelist_memory_is_unchanged_when_persistence_fails(self):
        original = set(self.analyzer.whitelisted_domains)
        self.analyzer.whitelisted_domains = {"trusted.example"}
        try:
            with patch.object(self.analyzer, "save_whitelist", return_value=False):
                self.assertFalse(self.analyzer.add_to_whitelist("new.example"))
                self.assertEqual(self.analyzer.whitelisted_domains, {"trusted.example"})
                self.assertFalse(self.analyzer.remove_from_whitelist("trusted.example"))
                self.assertEqual(self.analyzer.whitelisted_domains, {"trusted.example"})
        finally:
            self.analyzer.whitelisted_domains = original

    def test_legacy_packaged_state_migrates_with_validation(self):
        with tempfile.TemporaryDirectory(prefix="email-state-migration-") as root:
            legacy_dir = os.path.join(root, "legacy")
            target_dir = os.path.join(root, "app-data")
            os.makedirs(legacy_dir)
            os.makedirs(target_dir)
            with open(os.path.join(legacy_dir, "whitelisted_senders.json"), "w", encoding="utf-8") as whitelist_file:
                json.dump(["BÜCHER.Example.", "not a domain"], whitelist_file)
            with open(os.path.join(legacy_dir, "feedback_log.csv"), "w", newline="", encoding="utf-8") as feedback_file:
                writer = csv.writer(feedback_file)
                writer.writerow(["timestamp", "subject", "from", "body_text", "human_verdict"])
                writer.writerow(["2026-01-01", "Test", "a@example.com", "Body", "Safe"])

            migration_analyzer = EmailAnalyzer.__new__(EmailAnalyzer)
            migration_analyzer.model_dir = target_dir
            migration_analyzer.whitelist_path = os.path.join(target_dir, "whitelisted_senders.json")
            migration_analyzer.feedback_csv_path = os.path.join(target_dir, "feedback_log.csv")
            migration_analyzer.whitelisted_domains = set()
            migration_analyzer._migrate_legacy_state(legacy_dir)

            with open(migration_analyzer.whitelist_path, encoding="utf-8") as whitelist_file:
                self.assertEqual(json.load(whitelist_file), ["xn--bcher-kva.example"])
            self.assertTrue(os.path.exists(migration_analyzer.feedback_csv_path))


class ClassifierPersistenceRegressions(unittest.TestCase):
    def test_dns_timeouts_use_one_bounded_daemon_worker_pool(self):
        release = threading.Event()

        def blocking_resolver(_domain):
            release.wait(timeout=0.5)
            return None

        with patch.object(heuristics_module, "_resolve_domain", side_effect=blocking_resolver):
            for batch in range(8):
                domains = [f"slow-{batch}-{index}.invalid" for index in range(8)]
                heuristics_module.resolve_domains(domains, timeout=0.005, max_domains=8)
            release.set()
            deadline = time.monotonic() + 1.0
            while heuristics_module._dns_queue.unfinished_tasks and time.monotonic() < deadline:
                time.sleep(0.01)

        workers = [worker for worker in heuristics_module._dns_workers if worker.is_alive()]
        self.assertLessEqual(len(workers), 4)
        self.assertTrue(all(worker.daemon for worker in workers))

    def test_streamed_csv_preserves_multiline_bodies_and_unicode(self):
        csv_payload = (
            "subject,body,label\n"
            "Safe note,\"First line\nSecond line with café\",0\n"
            "Alert,\"Verify credentials now\",1\n"
        ).encode("utf-8")
        with patch(
            "data.download_and_train.urllib.request.urlopen",
            return_value=io.BytesIO(csv_payload),
        ):
            rows = stream_ceas_sample(max_rows_per_class=1)

        self.assertIn(("Safe", "Safe note", "First line\nSecond line with café"), rows)
        self.assertIn(("Malicious", "Alert", "Verify credentials now"), rows)

    def test_feedback_training_keeps_the_newest_five_thousand_rows(self):
        with tempfile.TemporaryDirectory(prefix="email-feedback-window-") as temp_dir:
            feedback_path = os.path.join(temp_dir, "feedback.csv")
            with open(feedback_path, "w", newline="", encoding="utf-8") as feedback_file:
                writer = csv.DictWriter(
                    feedback_file,
                    fieldnames=["subject", "body_text", "human_verdict"],
                )
                writer.writeheader()
                for index in range(5_001):
                    writer.writerow({
                        "subject": f"feedback-{index}",
                        "body_text": "new correction" if index == 5_000 else "older correction",
                        "human_verdict": "Malicious" if index == 5_000 else "Safe",
                    })

            classifier = NaiveBayesClassifier()
            with (
                patch.object(classifier, "train") as train_mock,
                patch.object(classifier, "save") as save_mock,
            ):
                self.assertTrue(classifier.train_on_feedback(
                    feedback_path,
                    os.path.join(temp_dir, "model.joblib"),
                    ["seed safe", "seed spam", "seed malicious"],
                    ["Safe", "Spam", "Malicious"],
                ))

            trained_emails, trained_labels = train_mock.call_args.args
            self.assertEqual(len(trained_emails), 5_003)
            self.assertNotIn("feedback-0\nolder correction", trained_emails)
            self.assertIn("feedback-5000\nnew correction", trained_emails)
            self.assertEqual(trained_labels[-1], "Malicious")
            save_mock.assert_called_once()

    def test_playwright_guard_covers_context_requests_and_websockets(self):
        class FakeContext:
            def route(self, pattern, handler):
                self.http_pattern = pattern
                self.http_handler = handler

            def route_web_socket(self, pattern, handler):
                self.websocket_pattern = pattern
                self.websocket_handler = handler

        class FakeRoute:
            def __init__(self):
                self.action = None

            def abort(self, reason):
                self.action = ("abort", reason)

            def continue_(self):
                self.action = ("continue", None)

        class FakeRequest:
            url = "http://127.0.0.1/private"

        class FakeWebSocketRoute:
            url = "ws://127.0.0.1/private"

            def __init__(self):
                self.action = None

            def close(self, **kwargs):
                self.action = ("close", kwargs)

            def connect_to_server(self):
                self.action = ("connect", None)

        context = FakeContext()
        _install_context_network_guards(context)
        http_route = FakeRoute()
        websocket_route = FakeWebSocketRoute()
        context.http_handler(http_route, FakeRequest())
        context.websocket_handler(websocket_route)

        self.assertEqual(context.http_pattern, "**/*")
        self.assertEqual(context.websocket_pattern, "**/*")
        self.assertEqual(http_route.action[0], "abort")
        self.assertEqual(websocket_route.action[0], "close")

        for method in (
            EmailAnalyzer.take_screenshot,
            EmailAnalyzer.start_sandbox,
            EmailAnalyzer.trace_link_redirects,
        ):
            source = inspect.getsource(method)
            self.assertIn("service_workers='block'", source)
            self.assertIn("accept_downloads=False", source)
            self.assertIn("_install_context_network_guards(context)", source)


class WebSecurityRegressions(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True)
        self.client = app.test_client()

    def test_cross_origin_json_post_is_rejected(self):
        response = self.client.post(
            "/api/analyze",
            json={"email_content": "Subject: Hello\n\nWorld"},
            headers={"Origin": "https://attacker.example"},
        )
        self.assertEqual(response.status_code, 403)

    def test_untrusted_host_is_rejected_for_pages_and_apis(self):
        response = self.client.get(
            "/api/history",
            base_url="http://evil.test:5000",
        )
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            "/api/analyze",
            json={"email_content": "Subject: Hello\n\nWorld"},
            base_url="http://evil.test:5000",
            headers={
                "Origin": "http://evil.test:5000",
                "Sec-Fetch-Site": "same-origin",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_non_json_post_is_rejected(self):
        response = self.client.post(
            "/api/analyze",
            data='{"email_content":"test"}',
            content_type="text/plain",
        )
        self.assertEqual(response.status_code, 415)

    def test_empty_analysis_and_incomplete_feedback_are_rejected(self):
        response = self.client.post("/api/analyze", json={"email_content": "  "})
        self.assertEqual(response.status_code, 400)

        response = self.client.post(
            "/api/feedback",
            json={
                "metadata": {"subject": "Test", "body_text": "Test"},
                "prediction": "Safe",
                "confidence": 0.8,
                "verdict": "",
            },
        )
        self.assertEqual(response.status_code, 400)

    def test_shutdown_endpoint_is_absent_and_dashboard_has_no_shutdown_beacon(self):
        response = self.client.post("/api/shutdown", json={})
        self.assertEqual(response.status_code, 404)

        dashboard_js = os.path.join(app.static_folder, "dashboard.js")
        with open(dashboard_js, "r", encoding="utf-8") as source_file:
            source = source_file.read()
        self.assertNotIn("navigator.sendBeacon", source)
        self.assertNotIn("/api/shutdown", source)
        self.assertEqual(source.count("/api/clear_history"), 1)

    def test_security_headers_are_applied(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("script-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")

    def test_clear_history_reinitializes_the_same_writable_directory(self):
        with tempfile.TemporaryDirectory(prefix="email-clear-history-") as temp_dir:
            temporary_analyzer = EmailAnalyzer(model_dir=temp_dir)
            with open(temporary_analyzer.feedback_csv_path, "w", encoding="utf-8") as feedback_file:
                feedback_file.write("timestamp,subject,from,body_text,model_prediction,model_confidence,human_verdict,defanged_links,attachments\n")

            with patch.object(web_module, "analyzer", temporary_analyzer):
                response = self.client.post("/api/clear_history", json={})

            self.assertEqual(response.status_code, 200)
            self.assertEqual(temporary_analyzer.model_dir, temp_dir)
            self.assertFalse(os.path.exists(temporary_analyzer.feedback_csv_path))
            self.assertIsNotNone(temporary_analyzer.classifier.pipeline)

    def test_native_server_uses_a_bound_fallback_port_when_5000_is_busy(self):
        class BusyProbe:
            def bind(self, _address):
                raise OSError("busy")

            def close(self):
                pass

        class FakeServer:
            server_port = 54321

        with (
            patch.object(web_module.socket, "socket", return_value=BusyProbe()),
            patch.object(web_module, "make_server", return_value=FakeServer()) as make_server_mock,
        ):
            server, port = web_module.create_app_server("127.0.0.1", is_docker=False)

        self.assertIsInstance(server, FakeServer)
        self.assertEqual(port, 54321)
        self.assertEqual(make_server_mock.call_args.args[1], 0)


if __name__ == "__main__":
    unittest.main()
