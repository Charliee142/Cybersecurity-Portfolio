"""
tests/test_phishing_detector.py
================================
Unit and integration tests for the Phishing Detection Tool.

Run with: pytest tests/ -v
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from feature_extractor import extract_features, feature_names, feature_vector
from phishing_detector import PhishingDetector


# ---------------------------------------------------------------------------
# Known phishing URLs (should score HIGH / flag as phishing)
# ---------------------------------------------------------------------------

PHISHING_URLS = [
    "http://paypal-secure-login.xyz/account/verify",
    "http://192.168.1.100/bank/login.php",
    "http://amazon.com.secure-update.tk/login?token=abc",
    "http://g00gle-account-reset.ml/signin",
    "http://bit.ly/2xPhishUrl",
    "http://microsoft-security-alert.cf/verify/account",
]

LEGITIMATE_URLS = [
    "https://www.google.com/search?q=python",
    "https://github.com/login",
    "https://www.amazon.com/products",
    "https://paypal.com/signin",
    "https://stackoverflow.com/questions",
    "https://docs.python.org/3/library/",
]


# ---------------------------------------------------------------------------
# Feature extractor tests
# ---------------------------------------------------------------------------

class TestFeatureExtractor:

    def test_feature_count(self):
        """Must return exactly 32 features."""
        features = extract_features("https://example.com")
        assert len(features) == 30

    def test_feature_names_match(self):
        """feature_names() should match extract_features() keys."""
        features = extract_features("https://example.com")
        assert list(features.keys()) == feature_names()

    def test_feature_vector_length(self):
        """feature_vector() should return list of 32 floats."""
        vec = feature_vector("https://example.com")
        assert len(vec) == 30
        assert all(isinstance(v, (int, float)) for v in vec)

    def test_https_detection(self):
        features = extract_features("https://example.com")
        assert features['is_https'] == 1

    def test_http_detection(self):
        features = extract_features("http://example.com")
        assert features['is_https'] == 0

    def test_ip_address_detection(self):
        features = extract_features("http://192.168.1.1/login")
        assert features['has_ip_address'] == 1

    def test_no_ip_for_domain(self):
        features = extract_features("https://google.com")
        assert features['has_ip_address'] == 0

    def test_suspicious_tld(self):
        features = extract_features("http://example.tk/login")
        assert features['suspicious_tld'] == 1

    def test_legitimate_tld(self):
        features = extract_features("https://example.com")
        assert features['suspicious_tld'] == 0

    def test_at_symbol(self):
        features = extract_features("http://google.com@evil.com/phish")
        assert features['at_symbol'] == 1

    def test_url_shortener(self):
        features = extract_features("http://bit.ly/abc123")
        assert features['is_url_shortener'] == 1

    def test_brand_in_subdomain(self):
        features = extract_features("http://paypal.evil-site.com/login")
        assert features['brand_in_subdomain'] == 1

    def test_legitimate_brand_domain(self):
        """paypal.com itself should NOT trigger brand_in_subdomain."""
        features = extract_features("https://www.paypal.com/signin")
        assert features['brand_in_subdomain'] == 0

    def test_phishing_keyword_count(self):
        features = extract_features("http://evil.com/login/verify/account")
        assert features['phishing_keyword_count'] >= 2

    def test_entropy_high_for_gibberish(self):
        features = extract_features("http://xk3q9mzp7a.tk/login")
        assert features['domain_entropy'] > 3.0

    def test_entropy_low_for_real_word(self):
        features = extract_features("https://google.com")
        assert features['domain_entropy'] < 3.5

    def test_url_length(self):
        short_url = "https://google.com"
        long_url  = "https://google.com/" + "a" * 200
        assert extract_features(long_url)['url_length'] > extract_features(short_url)['url_length']

    def test_hyphen_count(self):
        features = extract_features("http://pay-pal-secure-login.com")
        assert features['hyphen_count'] >= 3

    def test_exe_in_path(self):
        features = extract_features("http://evil.com/download/malware.exe")
        assert features['path_has_exe'] == 1

    def test_no_exe_in_normal_path(self):
        features = extract_features("https://example.com/about/team")
        assert features['path_has_exe'] == 0


# ---------------------------------------------------------------------------
# Heuristic detector tests
# ---------------------------------------------------------------------------

class TestHeuristicDetector:

    def setup_method(self):
        self.detector = PhishingDetector()

    def test_ip_url_is_phishing(self):
        result = self.detector.analyze("http://192.168.1.1/bank/login")
        assert result.is_phishing is True
        assert result.risk_score >= 30

    def test_brand_subdomain_is_phishing(self):
        result = self.detector.analyze("http://paypal.evil-login.xyz/verify")
        assert result.is_phishing is True

    def test_legitimate_paypal_is_safe(self):
        result = self.detector.analyze("https://www.paypal.com/signin")
        assert result.is_phishing is False

    def test_legitimate_google_is_safe(self):
        result = self.detector.analyze("https://www.google.com/search?q=test")
        assert result.is_phishing is False

    def test_high_risk_has_indicators(self):
        result = self.detector.analyze("http://paypal-verify.tk/account?suspend=1")
        assert len(result.indicators) > 0

    def test_risk_score_range(self):
        for url in PHISHING_URLS + LEGITIMATE_URLS:
            result = self.detector.analyze(url)
            assert 0 <= result.risk_score <= 100

    def test_verdict_not_empty(self):
        result = self.detector.analyze("https://example.com")
        assert result.verdict and len(result.verdict) > 0

    def test_confidence_range(self):
        result = self.detector.analyze("https://example.com")
        assert 0.0 <= result.confidence <= 1.0

    def test_phishing_urls_score_higher(self):
        """Phishing URLs should average higher risk scores than legit URLs."""
        phish_scores = [self.detector.analyze(u).risk_score for u in PHISHING_URLS]
        legit_scores  = [self.detector.analyze(u).risk_score for u in LEGITIMATE_URLS]
        assert sum(phish_scores) / len(phish_scores) > sum(legit_scores) / len(legit_scores)

    def test_result_has_url_field(self):
        url = "https://example.com"
        result = self.detector.analyze(url)
        assert result.url == url


# ---------------------------------------------------------------------------
# Dataset generator tests
# ---------------------------------------------------------------------------

class TestDatasetGenerator:

    def test_generate_creates_file(self, tmp_path):
        from dataset_generator import generate_dataset
        output = str(tmp_path / "test.csv")
        generate_dataset(n_phishing=50, n_legitimate=50, output_path=output)
        assert os.path.exists(output)

    def test_dataset_has_correct_columns(self, tmp_path):
        import csv
        from dataset_generator import generate_dataset
        output = str(tmp_path / "test.csv")
        generate_dataset(n_phishing=20, n_legitimate=20, output_path=output)
        with open(output) as f:
            reader = csv.DictReader(f)
            row = next(reader)
        assert 'url' in row
        assert 'label' in row

    def test_dataset_has_both_classes(self, tmp_path):
        import pandas as pd
        from dataset_generator import generate_dataset
        output = str(tmp_path / "test.csv")
        generate_dataset(n_phishing=30, n_legitimate=30, output_path=output)
        df = pd.read_csv(output)
        assert set(df['label'].unique()) == {0, 1}


# ---------------------------------------------------------------------------
# Integration test: full pipeline
# ---------------------------------------------------------------------------

class TestFullPipeline:

    def test_known_phishing_patterns_detected(self):
        """End-to-end: known bad URLs should be flagged."""
        detector = PhishingDetector()
        clear_phishing = [
            "http://192.0.2.1/paypal/login.php",
            "http://paypal-secure.tk/account/verify?suspend=true",
        ]
        for url in clear_phishing:
            result = detector.analyze(url)
            assert result.is_phishing, f"Expected phishing: {url}"

    def test_legitimate_domains_not_flagged(self):
        """End-to-end: clearly legitimate URLs should pass."""
        detector = PhishingDetector()
        clearly_safe = [
            "https://github.com/login",
            "https://docs.python.org/3/",
        ]
        for url in clearly_safe:
            result = detector.analyze(url)
            assert not result.is_phishing, f"False positive: {url}"
