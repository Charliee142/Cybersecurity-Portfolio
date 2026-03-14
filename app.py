"""
api/app.py
==========
REST API for the Phishing Detection Tool.
Built with Flask. Suitable for integration with browser extensions,
SIEM systems, or email gateways.

Endpoints:
  POST /api/v1/analyse          Analyse a single URL
  POST /api/v1/analyse/batch    Analyse up to 50 URLs
  GET  /api/v1/health           Health check + model status
  GET  /api/v1/features/:url    Return raw feature vector (for research)

Start:
  cd Phishing-Detection-Tool
  python api/app.py
"""

import sys
import os
import time
import json
import hashlib
from functools import wraps
from datetime import datetime
from collections import defaultdict

# Add parent dir to path so imports work
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from flask import Flask, request, jsonify
except ImportError:
    print("Flask not installed. Run: pip install flask")
    sys.exit(1)

from feature_extractor import extract_features, feature_names
from detector import analyse_url

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Simple in-memory rate limiting (use Redis in production)
# ---------------------------------------------------------------------------

REQUEST_COUNTS = defaultdict(list)
RATE_LIMIT_WINDOW = 60   # seconds
RATE_LIMIT_MAX    = 60   # requests per window


def rate_limit(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        client_ip = request.remote_addr or 'unknown'
        now = time.time()
        window_start = now - RATE_LIMIT_WINDOW

        # Remove old requests
        REQUEST_COUNTS[client_ip] = [
            t for t in REQUEST_COUNTS[client_ip] if t > window_start
        ]
        if len(REQUEST_COUNTS[client_ip]) >= RATE_LIMIT_MAX:
            return jsonify({
                'error': 'Rate limit exceeded',
                'limit': RATE_LIMIT_MAX,
                'window_seconds': RATE_LIMIT_WINDOW,
            }), 429

        REQUEST_COUNTS[client_ip].append(now)
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_url(url: str) -> tuple:
    """Returns (is_valid, error_message)."""
    if not url:
        return False, "URL is required"
    if len(url) > 2048:
        return False, "URL too long (max 2048 characters)"
    if not (url.startswith('http://') or url.startswith('https://')):
        return False, "URL must start with http:// or https://"
    return True, None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.route('/api/v1/health', methods=['GET'])
def health():
    """Health check and model status."""
    model_status = 'not_trained'
    model_accuracy = None
    model_trained_at = None

    try:
        from train_model import load_model
        _, metadata = load_model()
        model_status = 'loaded'
        model_accuracy = metadata.get('metrics', {}).get('accuracy')
        model_trained_at = metadata.get('trained_at')
    except FileNotFoundError:
        model_status = 'heuristic_fallback'

    return jsonify({
        'status': 'ok',
        'version': '1.0.0',
        'model_status': model_status,
        'model_accuracy': model_accuracy,
        'model_trained_at': model_trained_at,
        'timestamp': datetime.utcnow().isoformat() + 'Z',
    })


@app.route('/api/v1/analyse', methods=['POST'])
@rate_limit
def analyse_single():
    """
    Analyse a single URL.

    Request body (JSON):
      { "url": "https://example.com" }

    Response:
      {
        "url": "...",
        "is_phishing": false,
        "probability": 0.03,
        "risk_tier": "SAFE",
        "indicators": [...],
        "method": "ml_model",
        "request_id": "abc123"
      }
    """
    data = request.get_json(silent=True) or {}
    url = data.get('url', '').strip()

    valid, error = validate_url(url)
    if not valid:
        return jsonify({'error': error}), 400

    request_id = hashlib.md5(
        (url + str(time.time())).encode()
    ).hexdigest()[:8]

    t0 = time.time()
    result = analyse_url(url)
    elapsed = round(time.time() - t0, 3)

    return jsonify({
        **result,
        'request_id': request_id,
        'processing_time_s': elapsed,
        'analysed_at': datetime.utcnow().isoformat() + 'Z',
    })


@app.route('/api/v1/analyse/batch', methods=['POST'])
@rate_limit
def analyse_batch():
    """
    Analyse up to 50 URLs in one request.

    Request body (JSON):
      { "urls": ["https://...", "https://..."] }
    """
    data = request.get_json(silent=True) or {}
    urls = data.get('urls', [])

    if not isinstance(urls, list):
        return jsonify({'error': '"urls" must be a list'}), 400
    if len(urls) > 50:
        return jsonify({'error': 'Maximum 50 URLs per batch request'}), 400

    results = []
    summary = {'total': len(urls), 'phishing': 0, 'safe': 0, 'errors': 0}

    for url in urls:
        url = str(url).strip()
        valid, error = validate_url(url)
        if not valid:
            results.append({'url': url, 'error': error})
            summary['errors'] += 1
            continue

        result = analyse_url(url)
        results.append(result)
        if result['is_phishing']:
            summary['phishing'] += 1
        else:
            summary['safe'] += 1

    return jsonify({
        'summary': summary,
        'results': results,
        'analysed_at': datetime.utcnow().isoformat() + 'Z',
    })


@app.route('/api/v1/features', methods=['POST'])
@rate_limit
def get_features():
    """
    Return the raw 32-feature vector for a URL.
    Useful for research and model debugging.
    """
    data = request.get_json(silent=True) or {}
    url = data.get('url', '').strip()

    valid, error = validate_url(url)
    if not valid:
        return jsonify({'error': error}), 400

    try:
        features = extract_features(url)
        return jsonify({
            'url': url,
            'feature_count': len(features),
            'features': features,
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Endpoint not found', 'docs': '/api/v1/health'}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({'error': 'Method not allowed'}), 405


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == '__main__':
    print("\n🎣 Phishing Detection API")
    print("=" * 40)
    print("Endpoints:")
    print("  GET  /api/v1/health")
    print("  POST /api/v1/analyse         { url: '...' }")
    print("  POST /api/v1/analyse/batch   { urls: [...] }")
    print("  POST /api/v1/features        { url: '...' }")
    print("=" * 40)
    print("Tip: run 'python train_model.py --generate' first\n")

    app.run(host='0.0.0.0', port=5000, debug=False)
