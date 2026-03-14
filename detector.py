"""
detector.py
===========
Command-line interface for the Phishing Detection Tool.

Uses the trained Random Forest model + heuristic fallback
when no trained model is available.

Usage:
  python detector.py --url https://suspicious-site.com
  python detector.py --file urls.txt
  python detector.py --interactive
  python detector.py --demo
"""

import argparse
import json
import sys
import os
from typing import Optional

from feature_extractor import extract_features, feature_names


# ---------------------------------------------------------------------------
# Verdict formatting
# ---------------------------------------------------------------------------

SEVERITY_SYMBOLS = {
    'SAFE':        ('✅', '\033[92m'),   # green
    'LOW RISK':    ('⚠️ ', '\033[93m'),  # yellow
    'MEDIUM RISK': ('🚨', '\033[91m'),   # red
    'HIGH RISK':   ('🔴', '\033[91m'),   # red bold
}
RESET = '\033[0m'
BOLD  = '\033[1m'


def _colour(text: str, code: str) -> str:
    """Wrap text in ANSI colour if stdout is a TTY."""
    if sys.stdout.isatty():
        return f"{code}{text}{RESET}"
    return text


# ---------------------------------------------------------------------------
# Core prediction logic
# ---------------------------------------------------------------------------

def predict_with_model(url: str, model, metadata: dict) -> dict:
    """Run ML model prediction."""
    features = extract_features(url)
    X = [list(features.values())]
    prob = model.predict_proba(X)[0][1]          # P(phishing)
    label = model.predict(X)[0]

    # Map probability to risk tier
    if prob >= 0.80:
        risk_tier = 'HIGH RISK'
    elif prob >= 0.50:
        risk_tier = 'MEDIUM RISK'
    elif prob >= 0.25:
        risk_tier = 'LOW RISK'
    else:
        risk_tier = 'SAFE'

    # Identify top contributing features (for explainability)
    rf = model.named_steps['clf']
    importances = rf.feature_importances_
    feat_names = metadata.get('features', feature_names())
    top_features = sorted(zip(feat_names, importances, features.values()),
                          key=lambda x: x[1], reverse=True)[:5]

    indicators = []
    for fname, importance, value in top_features:
        if value and importance > 0.02:
            indicators.append(_explain_feature(fname, value))
    indicators = [i for i in indicators if i][:4]

    return {
        'url': url,
        'is_phishing': bool(label),
        'probability': round(float(prob), 4),
        'risk_tier': risk_tier,
        'indicators': indicators,
        'method': 'ml_model',
        'model_accuracy': metadata.get('metrics', {}).get('accuracy', 'N/A'),
    }


def predict_heuristic(url: str) -> dict:
    """Fallback heuristic when no model is trained yet."""
    from phishing_detector import PhishingDetector
    detector = PhishingDetector()
    result = detector.analyze(url)

    prob = result.risk_score / 100
    if prob >= 0.70:
        risk_tier = 'HIGH RISK'
    elif prob >= 0.40:
        risk_tier = 'MEDIUM RISK'
    elif prob >= 0.20:
        risk_tier = 'LOW RISK'
    else:
        risk_tier = 'SAFE'

    return {
        'url': url,
        'is_phishing': result.is_phishing,
        'probability': prob,
        'risk_tier': risk_tier,
        'indicators': result.indicators[:4],
        'method': 'heuristic',
        'model_accuracy': 'N/A (heuristic mode — run train_model.py for ML)',
    }


def _explain_feature(fname: str, value) -> Optional[str]:
    """Convert a feature name + value into a human-readable indicator."""
    explanations = {
        'has_ip_address':        'IP address used instead of a domain name',
        'brand_in_subdomain':    'Legitimate brand name impersonated in subdomain',
        'brand_in_path':         'Well-known brand name found in URL path',
        'at_symbol':             '@ symbol obscures the true destination host',
        'suspicious_tld':        f'High-risk top-level domain detected',
        'is_url_shortener':      'URL shortener conceals the actual destination',
        'double_slash':          'Double-slash redirect technique detected',
        'phishing_keyword_count':f'{int(value)} phishing-related keyword(s) in URL',
        'domain_entropy':        f'High domain entropy ({value:.2f}) — may be auto-generated',
        'digit_ratio_domain':    f'High digit ratio in domain ({value:.0%})',
        'long_subdomain':        'Unusually long subdomain string',
        'path_has_exe':          'Executable file extension in URL path',
        'has_port':              'Non-standard port in URL',
        'hyphen_count':          f'{int(value)} hyphens in domain — common obfuscation pattern',
        'url_length':            f'Very long URL ({int(value)} characters)',
        'query_length':          'Unusually long query string',
    }
    explanation = explanations.get(fname)
    if explanation and value:
        return explanation
    return None


def analyse_url(url: str) -> dict:
    """Auto-select ML or heuristic, run analysis, return result dict."""
    try:
        from train_model import load_model
        model, metadata = load_model()
        return predict_with_model(url, model, metadata)
    except (FileNotFoundError, ImportError):
        return predict_heuristic(url)


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def print_result(result: dict, verbose: bool = False):
    """Pretty-print analysis result to terminal."""
    tier = result['risk_tier']
    symbol, colour = SEVERITY_SYMBOLS.get(tier, ('?', ''))

    print()
    print(_colour(f"{'─'*55}", '\033[90m'))
    print(f" {symbol}  {_colour(tier, colour + BOLD)}")
    print(f"    URL         : {result['url'][:70]}")
    print(f"    Phishing    : {'YES' if result['is_phishing'] else 'NO'}")
    print(f"    Confidence  : {result['probability']:.1%}")
    print(f"    Method      : {result['method']}")

    if result['indicators']:
        print(f"\n    Indicators:")
        for ind in result['indicators']:
            print(f"      • {ind}")

    if verbose:
        print(f"\n    Model accuracy: {result['model_accuracy']}")

    print(_colour(f"{'─'*55}", '\033[90m'))
    print()


# ---------------------------------------------------------------------------
# Demo URLs (used with --demo flag)
# ---------------------------------------------------------------------------

DEMO_URLS = [
    ("https://paypal.com/signin",                                    "Legitimate"),
    ("https://github.com/login",                                     "Legitimate"),
    ("http://paypal-secure-verify.xyz/account/login",                "Phishing"),
    ("http://192.168.1.1/bank/signin.php",                          "Phishing (IP)"),
    ("http://amazon.com.secure-update.tk/verify?token=abc123xyz",   "Phishing"),
    ("http://bit.ly/3xR9kzP",                                       "Suspicious (shortener)"),
    ("https://microsoft.com/en-us/security",                        "Legitimate"),
    ("http://g00gle-account-verify.ml/reset?id=928374",             "Phishing"),
]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description='🎣 Phishing Detection Tool — ML-powered URL analyser',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python detector.py --url https://suspicious.tk/login
  python detector.py --file urls.txt
  python detector.py --interactive
  python detector.py --demo
  python detector.py --url https://example.com --json
        """
    )
    parser.add_argument('--url',         help='Single URL to analyse')
    parser.add_argument('--file',        help='Text file with one URL per line')
    parser.add_argument('--interactive', action='store_true', help='Interactive mode')
    parser.add_argument('--demo',        action='store_true', help='Run demo with sample URLs')
    parser.add_argument('--json',        action='store_true', help='Output JSON instead of text')
    parser.add_argument('--verbose',     action='store_true', help='Show extra detail')
    args = parser.parse_args()

    if args.demo:
        print(f"\n{BOLD}🎣 Phishing Detection Demo{RESET}")
        print("Testing 8 sample URLs...\n")
        results = []
        for url, expected in DEMO_URLS:
            result = analyse_url(url)
            result['expected'] = expected
            results.append(result)
            if not args.json:
                print(f"  Expected: {expected}")
                print_result(result, args.verbose)

        if args.json:
            print(json.dumps(results, indent=2))

        # Accuracy on demo set
        correct = sum(
            1 for r in results
            if (r['is_phishing'] and 'Phishing' in r['expected'])
            or (not r['is_phishing'] and 'Legitimate' in r['expected'])
        )
        print(f"Demo accuracy: {correct}/{len(results)} correct")
        return

    if args.url:
        result = analyse_url(args.url)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print_result(result, args.verbose)
        sys.exit(0 if not result['is_phishing'] else 1)

    if args.file:
        with open(args.file) as f:
            urls = [line.strip() for line in f if line.strip()]
        results = []
        for url in urls:
            result = analyse_url(url)
            results.append(result)
            if not args.json:
                print_result(result, args.verbose)
        if args.json:
            print(json.dumps(results, indent=2))
        phish_count = sum(1 for r in results if r['is_phishing'])
        print(f"\nScanned {len(results)} URLs — {phish_count} flagged as phishing.")
        return

    if args.interactive:
        print(f"\n{BOLD}🎣 Phishing Detection Tool — Interactive Mode{RESET}")
        print("Type a URL to analyse. Press Ctrl+C to exit.\n")
        while True:
            try:
                url = input("URL> ").strip()
                if not url:
                    continue
                result = analyse_url(url)
                print_result(result, args.verbose)
            except KeyboardInterrupt:
                print("\nGoodbye.")
                break
        return

    parser.print_help()


if __name__ == '__main__':
    main()
