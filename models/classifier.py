import csv
import hashlib
import os
import tempfile
import time
from collections import Counter, deque

import joblib
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC


CLASSES = ("Safe", "Spam", "Malicious")
MODEL_FORMAT_VERSION = 4


class NaiveBayesClassifier:
    """Compatibility wrapper around the upgraded local TF-IDF classifier.

    The historic class name is retained so existing callers keep working. The
    implementation combines word and character n-grams with a calibrated linear
    support-vector classifier. It is substantially more robust to unseen words,
    obfuscated brands, and class imbalance than the previous hand-written NB.
    """

    def __init__(self):
        self.pipeline = None
        self.class_counts = {label: 0 for label in CLASSES}
        self.dataset_hash = None
        self.seed_dataset_hash = None

    @staticmethod
    def _normalized_text(text):
        return " ".join(str(text or "").split()).casefold()

    @classmethod
    def _deduplicate(cls, emails, labels):
        records = {}
        conflicts = set()
        for text, label in zip(emails, labels):
            if label not in CLASSES:
                continue
            normalized = cls._normalized_text(text)
            if not normalized:
                continue
            digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            if digest in records and records[digest][1] != label:
                conflicts.add(digest)
                continue
            records.setdefault(digest, (str(text), label))

        clean = [value for digest, value in records.items() if digest not in conflicts]
        return [value[0] for value in clean], [value[1] for value in clean]

    @classmethod
    def calculate_dataset_hash(cls, emails, labels):
        clean_emails, clean_labels = cls._deduplicate(emails, labels)
        digest = hashlib.sha256()
        pairs = sorted(
            zip(clean_emails, clean_labels),
            key=lambda item: (item[1], cls._normalized_text(item[0])),
        )
        for text, label in pairs:
            digest.update(label.encode("utf-8"))
            digest.update(b"\0")
            digest.update(cls._normalized_text(text).encode("utf-8"))
            digest.update(b"\0")
        return digest.hexdigest()

    @classmethod
    def _build_pipeline(cls, emails, labels):
        features = FeatureUnion([
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    strip_accents="unicode",
                    min_df=1,
                    max_features=40_000,
                ),
            ),
            (
                "character",
                TfidfVectorizer(
                    analyzer="char",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                    min_df=1,
                    max_features=40_000,
                ),
            ),
        ])
        # Keep campaigns sharing the same normalized subject inside one
        # calibration fold. This avoids calibrating on a duplicate campaign and
        # then validating its probabilities on a near-identical message.
        groups = []
        groups_by_class = {label: set() for label in set(labels)}
        for text, label in zip(emails, labels):
            subject = cls._normalized_text(str(text).split("\n", 1)[0])
            group = subject or hashlib.sha256(
                cls._normalized_text(text).encode("utf-8")
            ).hexdigest()
            groups.append(group)
            groups_by_class[label].add(group)

        calibration_folds = min(3, *(len(values) for values in groups_by_class.values()))
        if calibration_folds >= 2:
            splitter = StratifiedGroupKFold(
                n_splits=calibration_folds,
                shuffle=True,
                random_state=42,
            )
            calibration_cv = list(splitter.split(emails, labels, groups))
            classifier = CalibratedClassifierCV(
                LinearSVC(C=1.0, class_weight="balanced", random_state=42),
                method="sigmoid",
                cv=calibration_cv,
                # Calibrate out of fold, then fit the decision boundary on all examples.
                ensemble=False,
            )
        else:
            # Very small third-party callers may not have two campaign groups
            # per class. Logistic regression still supplies honest probabilities
            # without requiring a separate calibration fold.
            classifier = LogisticRegression(
                C=2.0,
                class_weight="balanced",
                max_iter=1_500,
                random_state=42,
            )
        return Pipeline([("features", features), ("classifier", classifier)])

    def train(self, emails, labels):
        clean_emails, clean_labels = self._deduplicate(emails, labels)
        if len(set(clean_labels)) < 2:
            raise ValueError("Training requires at least two non-empty label classes")

        candidate = self._build_pipeline(clean_emails, clean_labels)
        candidate.fit(clean_emails, clean_labels)

        # Swap only after a successful fit so predictions never see a partial model.
        self.pipeline = candidate
        counts = Counter(clean_labels)
        self.class_counts = {label: counts.get(label, 0) for label in CLASSES}
        self.dataset_hash = self.calculate_dataset_hash(clean_emails, clean_labels)

    def predict(self, text):
        if self.pipeline is None:
            raise RuntimeError("Classifier is not trained")

        raw = self.pipeline.predict_proba([str(text or "")])[0]
        trained_classes = [str(label) for label in self.pipeline.classes_]
        probs = {label: 0.0 for label in CLASSES}
        for label, value in zip(trained_classes, raw):
            if label in probs:
                probs[label] = float(value)

        total = sum(probs.values())
        if total <= 0:
            raise RuntimeError("Classifier returned invalid probabilities")
        probs = {label: value / total for label, value in probs.items()}
        predicted = max(trained_classes, key=probs.get)
        return predicted, probs[predicted], probs

    def save(self, filepath):
        if self.pipeline is None:
            raise RuntimeError("Cannot save an untrained classifier")

        directory = os.path.dirname(os.path.abspath(filepath))
        os.makedirs(directory, exist_ok=True)
        payload = {
            "model_format_version": MODEL_FORMAT_VERSION,
            "sklearn_version": sklearn.__version__,
            "dataset_hash": self.dataset_hash,
            "seed_dataset_hash": self.seed_dataset_hash,
            "class_counts": self.class_counts,
            "pipeline": self.pipeline,
        }

        fd, temp_path = tempfile.mkstemp(
            prefix="email-assessor-model-", suffix=".tmp", dir=directory
        )
        os.close(fd)
        try:
            joblib.dump(payload, temp_path, compress=3)
            # Windows indexers and sync clients can briefly hold a newly
            # written file. Keep the update atomic, but tolerate that narrow
            # transient lock rather than failing an otherwise valid retrain.
            for attempt in range(5):
                try:
                    os.replace(temp_path, filepath)
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (2 ** attempt))
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except OSError:
                    # A sync/indexing process may still have the abandoned
                    # temporary file open. It is never used as model state.
                    pass

    def load(self, filepath, expected_dataset_hash=None):
        if not os.path.exists(filepath):
            return False
        try:
            payload = joblib.load(filepath)
            if not isinstance(payload, dict):
                return False
            if payload.get("model_format_version") != MODEL_FORMAT_VERSION:
                return False
            if payload.get("sklearn_version") != sklearn.__version__:
                return False
            persisted_seed_hash = payload.get("seed_dataset_hash") or payload.get("dataset_hash")
            if expected_dataset_hash and persisted_seed_hash != expected_dataset_hash:
                return False
            pipeline = payload.get("pipeline")
            if not hasattr(pipeline, "predict") or not hasattr(pipeline, "predict_proba"):
                return False

            self.pipeline = pipeline
            self.dataset_hash = payload.get("dataset_hash")
            self.seed_dataset_hash = payload.get("seed_dataset_hash")
            counts = payload.get("class_counts", {})
            self.class_counts = {label: int(counts.get(label, 0)) for label in CLASSES}
            return True
        except Exception:
            return False

    def train_on_feedback(self, feedback_csv_path, model_path, seed_emails, seed_labels):
        if not os.path.exists(feedback_csv_path):
            return False

        feedback_records = deque(maxlen=5_000)
        try:
            if hasattr(os, "chmod"):
                os.chmod(feedback_csv_path, 0o600)
        except Exception:
            pass

        try:
            with open(feedback_csv_path, "r", encoding="utf-8") as feedback_file:
                reader = csv.DictReader(feedback_file)
                required = {"body_text", "subject", "human_verdict"}
                if not required.issubset(set(reader.fieldnames or [])):
                    return False
                for row in reader:
                    verdict = row.get("human_verdict", "")
                    if verdict not in CLASSES:
                        continue
                    subject = row.get("subject", "")[:2_000]
                    body = row.get("body_text", "").replace(" [NEWLINE] ", "\n")[:1_000_000]
                    feedback_records.append((subject + "\n" + body, verdict))
        except Exception:
            return False

        if not feedback_records:
            return False

        emails = [record[0] for record in feedback_records]
        labels = [record[1] for record in feedback_records]
        self.train(list(seed_emails) + emails, list(seed_labels) + labels)
        self.seed_dataset_hash = self.calculate_dataset_hash(seed_emails, seed_labels)
        if model_path:
            self.save(model_path)
        return True
