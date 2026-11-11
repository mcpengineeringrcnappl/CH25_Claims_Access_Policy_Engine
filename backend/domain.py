"""Chapter 25 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    data = record['data']
    allowed = parameters.get('action', 'read') in data['allowed_actions'] and parameters.get('clearance', 'restricted') == data['classification']
    return result('Deny-by-default entitlement decision evaluated with explicit reasons.', {'subject': record['subject'], 'resource': data['resource'], 'action': parameters.get('action', 'read'), 'policy_version': '1.0', 'decision': 'permit' if allowed else 'deny', 'reason': 'Action and classification match' if allowed else 'No matching allow rule', 'exception_request': 'Human review required'}, allowed, {'exception_review': 'recorded'})
