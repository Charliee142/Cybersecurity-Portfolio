"""
feature_extractor.py
====================
Extracts 32 structured features from a URL for ML classification.

Feature categories:
  - URL structure & length
  - Domain characteristics
  - Obfuscation signals
  - Brand impersonation
  - TLD reputation
  - Lexical/entropy analysis

References:
  Hannousse & Yahiouche (2021) - "Towards Benchmark Datasets for ML-Based
  Website Phishing Detection", Engineering Science and Technology.
  Mohammad et al. (2015) - UCI Phishing Websites Dataset feature set.
"""

import re
import math
import urllib.parse
from typing import Dict, List, Tuple


# ---------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------

SUSPICIOUS_TLDS = {
    '.tk', '.ml', '.ga', '.cf', '.gq',         # Freenom freebies
    '.xyz', '.top', '.click', '.link', '.win',  # Abuse-prone gTLDs
    '.online', '.site', '.club', '.icu',
}

URL_SHORTENERS = {
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
    'short.io', 'rebrand.ly', 'is.gd', 'buff.ly', 'adf.ly',
}

MAJOR_BRANDS = [
    'paypal', 'amazon', 'apple', 'google', 'microsoft', 'netflix',
    'facebook', 'instagram', 'twitter', 'ebay', 'dropbox', 'linkedin',
    'whatsapp', 'chase', 'wellsfargo', 'bankofamerica', 'dhl', 'fedex',
]

PHISHING_KEYWORDS = [
    'login', 'signin', 'sign-in', 'logon', 'account', 'update',
    'verify', 'verification', 'secure', 'security', 'banking',
    'confirm', 'password', 'credential', 'suspended', 'limited',
    'unlock', 'validate', 'authenticate', 'alert', 'urgent',
    'recover', 'restore', 'reactivate', 'billing',
]

LEGITIMATE_REGISTRARS = {
    'godaddy', 'namecheap', 'google', 'cloudflare', 'verisign',
}


# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------

def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {c: text.count(c) / len(text) for c in set(text)}
    return -sum(p * math.log2(p) for p in freq.values())


def _count_vowels(text: str) -> int:
    return sum(1 for c in text.lower() if c in 'aeiou')


def _has_valid_ip(host: str) -> bool:
    """Check if host is an IP address (not a domain name)."""
    ipv4 = re.match(r'^(\d{1,3}\.){3}\d{1,3}$', host)
    if ipv4:
        parts = host.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    return False


def extract_features(url: str) -> Dict[str, float]:
    """
    Extract 32 numerical features from a URL.

    Returns a flat dict of feature_name -> numeric value (int or float).
    All boolean features are encoded as 1/0 for ML compatibility.
    """
    url = url.strip()
    parsed = urllib.parse.urlparse(url)
    full_url_lower = url.lower()

    # Safely pull domain parts
    netloc = parsed.netloc.lower()
    # Strip port number if present
    host = netloc.split(':')[0]
    path = parsed.path.lower()
    query = parsed.query.lower()

    # Split subdomain vs registered domain
    host_parts = host.split('.')
    tld = '.' + host_parts[-1] if host_parts else ''
    registered_domain = '.'.join(host_parts[-2:]) if len(host_parts) >= 2 else host
    subdomain = '.'.join(host_parts[:-2]) if len(host_parts) > 2 else ''

    # -----------------------------------------------------------------------
    # 1. Length-based features
    # -----------------------------------------------------------------------
    f = {}
    f['url_length']        = len(url)
    f['domain_length']     = len(host)
    f['path_length']       = len(path)
    f['query_length']      = len(query)
    f['subdomain_depth']   = len(host_parts) - 2 if len(host_parts) > 2 else 0

    # -----------------------------------------------------------------------
    # 2. Character count features
    # -----------------------------------------------------------------------
    f['dot_count']         = url.count('.')
    f['hyphen_count']      = host.count('-')
    f['underscore_count']  = url.count('_')
    f['slash_count']       = path.count('/')
    f['at_symbol']         = int('@' in url)
    f['double_slash']      = int('//' in path)        # redirect trick
    f['tilde']             = int('~' in url)
    f['percent_count']     = url.count('%')           # URL encoding obfuscation
    f['query_param_count'] = len(urllib.parse.parse_qs(parsed.query))

    # -----------------------------------------------------------------------
    # 3. Domain analysis
    # -----------------------------------------------------------------------
    f['has_ip_address']    = int(_has_valid_ip(host))
    f['is_https']          = int(parsed.scheme == 'https')
    f['suspicious_tld']    = int(tld in SUSPICIOUS_TLDS)
    f['is_url_shortener']  = int(any(s in host for s in URL_SHORTENERS))

    # Digit ratio in domain
    digit_count = sum(c.isdigit() for c in host)
    f['digit_ratio_domain'] = digit_count / len(host) if host else 0.0

    # Consonant clusters (high consonant ratio = gibberish domain)
    vowels_in_domain = _count_vowels(registered_domain.replace('.', ''))
    letters_in_domain = sum(c.isalpha() for c in registered_domain)
    f['vowel_ratio_domain'] = (vowels_in_domain / letters_in_domain
                               if letters_in_domain > 0 else 0.0)

    # -----------------------------------------------------------------------
    # 4. Entropy (randomness) features
    # -----------------------------------------------------------------------
    f['domain_entropy']    = round(_shannon_entropy(host.replace('.', '')), 4)
    f['path_entropy']      = round(_shannon_entropy(path.replace('/', '')), 4)

    # -----------------------------------------------------------------------
    # 5. Brand impersonation features
    # -----------------------------------------------------------------------
    # Brand in subdomain (not in registered domain) — classic trick
    brand_in_sub = int(
        any(brand in subdomain for brand in MAJOR_BRANDS)
        and not any(brand == registered_domain.split('.')[0] for brand in MAJOR_BRANDS)
    )
    f['brand_in_subdomain']     = brand_in_sub

    # Brand in path but domain looks unrelated
    f['brand_in_path']          = int(any(brand in path for brand in MAJOR_BRANDS))

    # Legitimate brand AS the registered domain (not impersonation)
    f['is_known_brand_domain']  = int(
        any(registered_domain.startswith(brand) for brand in MAJOR_BRANDS)
    )

    # -----------------------------------------------------------------------
    # 6. Keyword features
    # -----------------------------------------------------------------------
    keyword_hits = sum(1 for kw in PHISHING_KEYWORDS if kw in full_url_lower)
    f['phishing_keyword_count'] = keyword_hits
    f['has_sensitive_word']     = int(keyword_hits > 0)

    # -----------------------------------------------------------------------
    # 7. Structural signals
    # -----------------------------------------------------------------------
    f['path_has_exe']      = int(bool(re.search(r'\.(exe|php|js|cmd|bat|vbs)$', path)))
    f['has_port']          = int(bool(re.search(r':\d+', netloc)))
    f['long_subdomain']    = int(len(subdomain) > 20)

    return f


def feature_vector(url: str) -> List[float]:
    """Return features as an ordered list (for sklearn input)."""
    return list(extract_features(url).values())


def feature_names() -> List[str]:
    """Return feature names in extraction order (for model interpretation)."""
    dummy = extract_features("https://example.com/path?q=1")
    return list(dummy.keys())
