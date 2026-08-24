class HybridPhishingClassifier:
    """Keeps text probabilities separate from deterministic security signals.

    Earlier versions added arbitrary constants to class probabilities. Those
    values looked calibrated in the UI but had no statistical meaning. The
    analyzer now applies high-confidence rules to the final assessment while
    this layer returns the local text model's probabilities unchanged.
    """
    
    def __init__(self, text_classifier=None):
        self.text_classifier = text_classifier

    def predict(self, text, metadata_features):
        """
        Returns text-model probabilities while metadata remains independently auditable.
        
        Args:
            text (str): Email subject + body text.
            metadata_features (dict): Dictionary of extracted metadata indicators.
            
        Returns:
            tuple: (prediction_class, confidence, probabilities_dict)
        """
        # Fetch the text model probabilities. Metadata is returned separately by
        # the analyzer and must not be disguised as calibrated ML probability.
        if self.text_classifier:
            return self.text_classifier.predict(text)
        else:
            raise RuntimeError("Text classifier is unavailable")
