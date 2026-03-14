"""
dataset_generator.py
====================
Generates a labelled training dataset of phishing and legitimate URLs.

In production you would use real datasets such as:
  - PhishTank (phishtank.org) — live phishing URLs
  - OpenPhish  (openphish.com) — free phishing feed
  - Alexa/Tranco Top-1M — legitimate domains
  - UC Irvine ML Repository — Phishing Websites dataset

This generator creates a synthetic but realistic dataset that mirrors
real-world URL distributions for demonstration and testing purposes.
"""

import random
import string
import csv
import os
from typing import List, Tuple

random.seed(42)  # reproducibility


# ---------------------------------------------------------------------------
# Legitimate URL templates (structured like real sites)
# ---------------------------------------------------------------------------

LEGITIMATE_DOMAINS = [
    "google.com", "youtube.com", "amazon.com", "wikipedia.org",
    "reddit.com", "github.com", "stackoverflow.com", "linkedin.com",
    "microsoft.com", "apple.com", "netflix.com", "twitter.com",
    "bbc.com", "cnn.com", "nytimes.com", "theguardian.com",
    "paypal.com", "ebay.com", "shopify.com", "stripe.com",
    "cloudflare.com", "digitalocean.com", "heroku.com", "vercel.com",
]

LEGITIMATE_PATHS = [
    "/", "/about", "/contact", "/products", "/services",
    "/blog/post-title", "/docs/getting-started", "/help/faq",
    "/login", "/signup", "/dashboard", "/profile/settings",
    "/search?q=example", "/news/technology", "/shop/category",
]

LEGITIMATE_SUBDOMAINS = ["www", "mail", "docs", "support", "api", "blog", "shop"]


def _random_word(min_len=4, max_len=10) -> str:
    """Generate a random lowercase word."""
    return ''.join(random.choices(string.ascii_lowercase, k=random.randint(min_len, max_len)))


def _random_gibberish(length=12) -> str:
    """Generate a high-entropy gibberish string (looks like auto-generated domain)."""
    chars = string.ascii_lowercase + string.digits
    return ''.join(random.choices(chars, k=length))


# ---------------------------------------------------------------------------
# Phishing URL generators (one function per attack pattern)
# ---------------------------------------------------------------------------

PHISHING_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click']
BRANDS = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'netflix',
          'facebook', 'instagram', 'chase', 'wellsfargo', 'dhl', 'ebay']
PHISHING_WORDS = ['secure', 'verify', 'update', 'account', 'login',
                  'confirm', 'suspended', 'unlock', 'validate', 'alert']


def _gen_brand_subdomain() -> str:
    """paypal.secure-login.xyz/account/verify"""
    brand = random.choice(BRANDS)
    tld = random.choice(PHISHING_TLDS)
    path_word = random.choice(PHISHING_WORDS)
    return f"http://{brand}.{_random_word()}-{_random_word()}{tld}/{path_word}/{_random_word()}"


def _gen_brand_hyphen() -> str:
    """paypal-secure-update.com/login"""
    brand = random.choice(BRANDS)
    word = random.choice(PHISHING_WORDS)
    tld = random.choice(['.com', '.net', '.org'] + PHISHING_TLDS)
    return f"http://{brand}-{word}-{_random_word()}{tld}/{_random_word()}"


def _gen_ip_based() -> str:
    """http://192.168.x.x/bank/login"""
    ip = f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    word = random.choice(PHISHING_WORDS)
    return f"http://{ip}/{word}/{_random_word()}.php"


def _gen_long_url() -> str:
    """Very long URL with brand name buried"""
    brand = random.choice(BRANDS)
    garbage = '-'.join(_random_word() for _ in range(4))
    tld = random.choice(PHISHING_TLDS)
    params = '&'.join(f"{_random_word()}={_random_word(8,16)}" for _ in range(5))
    return f"http://{garbage}{tld}/{brand}/{_random_word()}/{_random_word()}?{params}"


def _gen_obfuscated() -> str:
    """Uses @ symbol or double slash"""
    brand = random.choice(BRANDS)
    fake_host = f"{_random_word()}{random.choice(PHISHING_TLDS)}"
    return f"http://{brand}.com@{fake_host}/{_random_word()}"


def _gen_url_shortener_phish() -> str:
    """Phishing URL behind a URL shortener"""
    shorteners = ['bit.ly', 'tinyurl.com', 'ow.ly', 'is.gd']
    shortener = random.choice(shorteners)
    code = ''.join(random.choices(string.ascii_letters + string.digits, k=6))
    return f"http://{shortener}/{code}"


def _gen_gibberish_domain() -> str:
    """High-entropy randomly generated domain"""
    domain = _random_gibberish(10)
    tld = random.choice(PHISHING_TLDS)
    word = random.choice(PHISHING_WORDS)
    return f"http://{domain}{tld}/{word}"


def _gen_legitimate_url() -> str:
    """Realistic legitimate URL"""
    scheme = random.choice(['https', 'https', 'https', 'http'])  # mostly https
    subdomain = random.choice(LEGITIMATE_SUBDOMAINS + ['', ''])
    domain = random.choice(LEGITIMATE_DOMAINS)
    path = random.choice(LEGITIMATE_PATHS)
    host = f"{subdomain}.{domain}" if subdomain else domain
    return f"{scheme}://{host}{path}"


# ---------------------------------------------------------------------------
# Dataset assembly
# ---------------------------------------------------------------------------

PHISHING_GENERATORS = [
    _gen_brand_subdomain,
    _gen_brand_hyphen,
    _gen_ip_based,
    _gen_long_url,
    _gen_obfuscated,
    _gen_url_shortener_phish,
    _gen_gibberish_domain,
]


def generate_dataset(n_phishing: int = 1500,
                     n_legitimate: int = 1500,
                     output_path: str = "data/urls_dataset.csv") -> str:
    """
    Generate a balanced CSV dataset of labelled URLs.

    Columns: url, label (1=phishing, 0=legitimate)
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    rows: List[Tuple[str, int]] = []

    # Generate phishing URLs (balanced across attack patterns)
    per_gen = n_phishing // len(PHISHING_GENERATORS)
    for gen_fn in PHISHING_GENERATORS:
        for _ in range(per_gen):
            try:
                rows.append((gen_fn(), 1))
            except Exception:
                pass
    # Top up to exactly n_phishing
    while len([r for r in rows if r[1] == 1]) < n_phishing:
        rows.append((random.choice(PHISHING_GENERATORS)(), 1))

    # Generate legitimate URLs
    for _ in range(n_legitimate):
        rows.append((_gen_legitimate_url(), 0))

    # Shuffle to prevent order bias
    random.shuffle(rows)

    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(['url', 'label'])
        writer.writerows(rows)

    phish_count = sum(1 for r in rows if r[1] == 1)
    legit_count = sum(1 for r in rows if r[1] == 0)
    print(f"Dataset saved to {output_path}")
    print(f"  Phishing URLs : {phish_count}")
    print(f"  Legitimate URLs: {legit_count}")
    print(f"  Total         : {len(rows)}")
    return output_path


if __name__ == "__main__":
    generate_dataset()
