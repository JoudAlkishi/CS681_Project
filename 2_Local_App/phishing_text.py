"""Single-artifact text analysis adapted from the teammate's Colab notebook.
Importing this module does not read datasets, call Groq, or write files.
Original notebook cells remain in the source notebook for reproducibility.
"""
import json
import os
import re
import time
import random
import unicodedata
from urllib.parse import urlparse

MODEL = 'openai/gpt-oss-120b'



# Extractor from original cell 25. Channel-specific constants avoid collisions.
EMAIL_BRANDS = ['paypal', 'netflix', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'instagram', 'whatsapp', 'docusign', 'dropbox', 'linkedin', 'chase', 'wells fargo', 'bank of america', 'citibank', 'hsbc', 'barclays', 'fedex', 'dhl', 'ups', 'usps', 'ebay', 'adobe', 'office365', 'outlook', 'icloud', 'spotify', 'emirates nbd', 'bdo']
EMAIL_URGENT = ['urgent', 'immediately', 'suspend', 'suspended', 'deactivat', 'terminat', 'expire', 'expired', 'verify', 'verification', 'confirm your', 'unusual', 'suspicious', 'unauthorized', 'locked', 'restricted', 'final notice', 'within 24 hours', 'act now', 'failure to', 'will be closed', 'blacklist']
EMAIL_MAIL_RE = re.compile('[\\w\\.\\-\\+]+@[\\w\\.\\-]+\\.\\w+')

def sender_domain(sender):
    m = EMAIL_MAIL_RE.search(str(sender))
    return m.group(0).split('@')[-1].lower().strip('> ') if m else ''

def display_name(sender):
    return re.sub('<[^>]*>', '', str(sender)).replace('"', '').strip()

def has_fake_letters(text):
    """Cyrillic or Greek letters hiding inside Latin words."""
    found = set()
    for ch in str(text):
        if ch.isalpha() and ord(ch) > 127:
            name = unicodedata.name(ch, '')
            if 'CYRILLIC' in name or 'GREEK' in name:
                found.add(ch)
    return sorted(found)

def extract(sender, subject, body):
    sig = []
    dom = sender_domain(sender)
    name = display_name(sender)
    text = (str(subject) + ' ' + str(body)).lower()
    sig.append('Sender domain: %s' % (dom or 'not found'))
    sig.append('Display name: %s' % (name or 'none'))
    for b in [x for x in EMAIL_BRANDS if x in name.lower()]:
        if b.replace(' ', '') not in dom.replace('-', '').replace('.', ''):
            sig.append('MISMATCH: display name says "%s" but domain is %s' % (b, dom))
    for b in [x for x in EMAIL_BRANDS if x in text][:3]:
        if b.replace(' ', '') not in dom.replace('-', '').replace('.', ''):
            sig.append('Text mentions "%s" but sender domain is %s' % (b, dom))
    fake = has_fake_letters(name)
    if fake:
        sig.append('Display name uses non-Latin lookalike characters: %s' % ' '.join(fake))
    hits = sorted({w for w in EMAIL_URGENT if w in text})
    if hits:
        sig.append('Urgency or threat wording: %s' % ', '.join(hits[:6]))
    if re.search('password|login credential|sign in to verify|account details', text):
        sig.append('Asks the reader to log in or supply account details')
    if len(sig) == 2:
        sig.append('No suspicious signals found')
    return '\n'.join(sig)


# Extractor from original cell 29. Channel-specific constants avoid collisions.
SMS_SHORTENERS = ['bit.ly', 'tinyurl', 't.ly', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly', 'rebrand.ly', 'shorturl', 'tiny.cc', 'rb.gy', 'buff.ly']
SMS_URGENT = ['urgent', 'immediately', 'expire', 'expired', 'suspend', 'claim now', 'act now', 'final', 'last chance', '24 hours', '48 hours', 'asap', 'verify', 'confirm', 'update your', 'account', 'locked', 'blocked']
SMS_PRIZE = ['won', 'winner', 'win', 'prize', 'free', 'award', 'congratulations', 'selected', 'claim', 'reward', 'cash', 'voucher', 'bonus', 'guaranteed']
SMS_MONEY = re.compile('[£$€]\\s?\\d|(\\d+\\s?(pounds|usd|gbp|dollars))', re.IGNORECASE)
SMS_URL_RE = re.compile('(?:https?://|www\\.)[^\\s]+|\\b[\\w\\-]+\\.(?:com|net|co\\.uk|org|info|biz|ru|tk)\\b', re.IGNORECASE)
SMS_PREMIUM = re.compile('\\b(08\\d{8,9}|09\\d{8,9}|1\\d{3}\\s?\\d{3}\\s?\\d{4})\\b')
SMS_SHOUT = re.compile('\\b[A-Z]{4,}\\b')

def extract_sms(text):
    sig = []
    t = str(text)
    low = t.lower()
    sig.append('Message length: %d characters' % len(t))
    urls = SMS_URL_RE.findall(t)
    urls = [u if isinstance(u, str) else u[0] for u in urls]
    if urls:
        sig.append('Links found: %d' % len(urls))
        for u in urls[:4]:
            note = '  [shortened link]' if any((s in u.lower() for s in SMS_SHORTENERS)) else ''
            sig.append('  link: %s%s' % (u[:70], note))
    else:
        sig.append('Links found: 0')
    nums = SMS_PREMIUM.findall(t)
    if nums:
        sig.append('Contains a premium-rate or unfamiliar number: %s' % ', '.join(nums[:3]))
    prize = sorted({w for w in SMS_PRIZE if re.search('\\b%s\\b' % w, low)})
    if prize:
        sig.append('Prize or reward wording: %s' % ', '.join(prize[:6]))
    urg = sorted({w for w in SMS_URGENT if w in low})
    if urg:
        sig.append('Urgency wording: %s' % ', '.join(urg[:6]))
    if SMS_MONEY.search(t):
        sig.append('Mentions a specific money amount')
    if re.search('\\b(text|txt|reply|send)\\s+[A-Z0-9]{2,}\\b', t):
        sig.append('Asks the reader to reply with a keyword code')
    caps = SMS_SHOUT.findall(t)
    if len(caps) >= 2:
        sig.append('Uses all-capital words: %s' % ', '.join(caps[:5]))
    if len(sig) == 2 and 'Links found: 0' in sig:
        sig.append('No suspicious signals found')
    return '\n'.join(sig)


# Extractor from original cell 30. Channel-specific constants avoid collisions.
URL_BRANDS = ['paypal', 'netflix', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'instagram', 'whatsapp', 'docusign', 'dropbox', 'linkedin', 'chase', 'wellsfargo', 'bankofamerica', 'citibank', 'hsbc', 'barclays', 'fedex', 'dhl', 'ups', 'usps', 'ebay', 'adobe', 'office365', 'outlook', 'icloud', 'att', 'verizon', 'netflix', 'steam', 'binance', 'coinbase']
URL_FREE_HOST = ['weebly', 'wixsite', 'firebaseapp', 'firebasestorage', 'web.app', 'blogspot', '000webhost', 'github.io', 'glitch.me', 'repl.co', 'sites.google.com', 'forms.gle', 'herokuapp', 'netlify.app', 'pages.dev', 'r2.dev', 'duckdns', 'no-ip', 'serveo', 'ngrok']
URL_SHORTENERS = ['bit.ly', 'tinyurl', 't.ly', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly', 'rebrand.ly', 'shorturl', 'tiny.cc', 'rb.gy']
URL_RISKY_TLD = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.buzz', '.click', '.work', '.country', '.stream', '.download', '.loan', '.ru', '.su']
URL_SENSITIVE = ['login', 'signin', 'sign-in', 'verify', 'secure', 'account', 'update', 'confirm', 'password', 'banking', 'wallet', 'recover', 'unlock', 'validation', 'authentication', 'billing', 'payment', 'invoice']

def fake_letters(text):
    out = set()
    for ch in str(text):
        if ch.isalpha() and ord(ch) > 127:
            n = unicodedata.name(ch, '')
            if 'CYRILLIC' in n or 'GREEK' in n:
                out.add(ch)
    return sorted(out)

def extract_url(url):
    sig = []
    u = str(url).strip()
    p = urlparse(u if '://' in u else 'http://' + u)
    host = p.netloc.lower()
    path = (p.path + '?' + p.query).lower()
    sig.append('Domain: %s' % (host or 'not found'))
    sig.append('Full length: %d characters' % len(u))
    if re.match('^\\d{1,3}(\\.\\d{1,3}){3}', host):
        sig.append('Uses a raw IP address instead of a domain name')
    labels = [x for x in host.split('.') if x]
    if len(labels) >= 4:
        sig.append('Deep subdomain nesting: %d levels (%s)' % (len(labels), host))
    root = '.'.join(labels[-2:]) if len(labels) >= 2 else host
    for b in URL_BRANDS:
        if b in host.replace('-', '') and b not in root.replace('-', ''):
            sig.append('Brand "%s" appears in a subdomain, not in the real domain (%s)' % (b, root))
        elif b in path.replace('-', '') and b not in root.replace('-', ''):
            sig.append('Brand "%s" appears in the path, not in the domain (%s)' % (b, root))
    if any((f in host for f in URL_FREE_HOST)):
        sig.append('Hosted on a free or file-sharing platform')
    if any((s in host for s in URL_SHORTENERS)):
        sig.append('Uses a link shortening service')
    for t in URL_RISKY_TLD:
        if host.endswith(t):
            sig.append('Uses the %s top-level domain, often abused' % t)
            break
    fake = fake_letters(host)
    if fake:
        sig.append('Domain contains non-Latin lookalike characters: %s' % ' '.join(fake))
    hits = sorted({w for w in URL_SENSITIVE if w in host or w in path})
    if hits:
        sig.append('Address contains security or account wording: %s' % ', '.join(hits[:6]))
    if host.count('-') >= 3:
        sig.append('Domain contains %d hyphens' % host.count('-'))
    if len(re.findall('\\d', host)) >= 6:
        sig.append('Domain contains many digits')
    if len(path) > 80:
        sig.append('Very long path or query string (%d characters)' % len(path))
    if len(sig) == 2:
        sig.append('No suspicious signals found')
    return '\n'.join(sig)

PROMPT_A = 'You are a security analyst. Analyse the artifact below and decide whether it is a social engineering attack.\n\nArtifact type: {channel}\n\n--- ARTIFACT ---\n{artifact}\n--- END ARTIFACT ---\n\nReply with ONLY valid JSON and nothing else. Do not wrap it in markdown fences.\n\n{{\n  "verdict": "attack" or "benign",\n  "explanation": "2-4 sentences for a non-technical reader. Say what the message is trying to do and name the specific parts that led to your decision. Avoid technical jargon.",\n  "diagram": "Mermaid flowchart code showing the warning signs you found, or an empty string if there are none"\n}}'

PROMPT_B = 'You are a security analyst. Analyse the artifact below and decide whether it is a social engineering attack.\n\nArtifact type: {channel}\n\n--- ARTIFACT ---\n{artifact}\n--- END ARTIFACT ---\n\n--- SIGNALS FOUND BY AUTOMATED ANALYSIS ---\n{signals}\n--- END SIGNALS ---\n\nReply with ONLY valid JSON and nothing else. Do not wrap it in markdown fences.\n\n{{\n  "verdict": "attack" or "benign",\n  "explanation": "2-4 sentences for a non-technical reader. Say what the message is trying to do and name the specific parts that led to your decision. Avoid technical jargon.",\n  "diagram": "Mermaid flowchart code showing the warning signs you found, or an empty string if there are none"\n}}'

def parse(raw):
    if not raw:
        return None
    t = raw.strip()
    if t.startswith('```'):
        t = t.split('```')[1]
        if t.startswith('json'):
            t = t[4:]
    t = t.strip()
    a, b = (t.find('{'), t.rfind('}'))
    if a == -1 or b == -1:
        return None
    try:
        return json.loads(t[a:b + 1])
    except Exception:
        return None


def prepare_request(channel, text, condition="B", sender="", subject=""):
    """Prepare A (artifact only) or B (artifact plus heuristic signals)."""
    if channel not in ("email", "sms", "url"):
        raise ValueError("channel must be email, sms, or url.")
    if condition not in ("A", "B"):
        raise ValueError("condition must be A or B; C is a separate study analysis.")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Please supply a nonempty message or URL.")
    if not isinstance(sender, str) or not isinstance(subject, str):
        raise ValueError("sender and subject must be strings.")
    if channel == "email":
        artifact = f"From: {sender}\nSubject: {subject}\n\n{text}"
        signals = extract(sender, subject, text)
    elif channel == "sms":
        artifact, signals = text, extract_sms(text)
    else:
        artifact, signals = text, extract_url(text)
    template = PROMPT_A if condition == "A" else PROMPT_B
    return {"channel": channel, "condition": condition, "artifact": artifact,
            "signals": signals,
            "prompt": template.format(channel=channel, artifact=artifact, signals=signals)}


def call_model(prompt, max_tries=6):
    """Use the local environment key; retry rate limits with the original backoff."""
    if type(max_tries) is not int or not 1 <= max_tries <= 6:
        raise ValueError("max_tries must be an integer from 1 to 6.")
    key = os.getenv("GROQ_API_KEY")
    if not key:
        return None, "GROQ_API_KEY was not found."
    from groq import Groq, RateLimitError, APIStatusError, APIConnectionError, APIError
    # Explicit retries avoid stacking SDK retries on the notebook retry loop.
    with Groq(api_key=key, timeout=60.0, max_retries=0) as client:
        for attempt in range(max_tries):
            try:
                response = client.chat.completions.create(
                    model=MODEL, messages=[{"role": "user", "content": prompt}])
                if not response.choices or not response.choices[0].message.content:
                    return None, "The model returned an empty response."
                return response.choices[0].message.content, None
            except RateLimitError:
                if attempt + 1 == max_tries:
                    return None, "Groq API error: HTTP 429 (retry limit reached)."
                time.sleep(min(30, 2 ** attempt) + random.random() * 2)
            except APIConnectionError:
                return None, "Connection failed or the request timed out."
            except APIStatusError as error:
                return None, f"Groq API error: HTTP {error.status_code}"
            except APIError:
                return None, "An unexpected Groq API error occurred."


def analyze_artifact(channel, text, condition="B", sender="", subject=""):
    """Return validated verdict, explanation, and Mermaid from the same response.

    A valid text response does not guarantee correct classification or valid Mermaid.
    The caller must render only attack results and retain the text if rendering fails.
    """
    request = prepare_request(channel, text, condition, sender, subject)
    raw, error = call_model(request["prompt"])
    result = {**request, "model": MODEL, "success": False, "error": error,
              "raw": raw, "verdict": None, "explanation": None, "diagram": None}
    if error:
        return result
    parsed = parse(raw)
    if not isinstance(parsed, dict) or any(
        not isinstance(parsed.get(k), str) for k in ("verdict", "explanation", "diagram")
    ):
        result["error"] = "Response must contain string verdict, explanation, and diagram fields."
        return result
    verdict = parsed["verdict"].strip().lower()
    if verdict not in ("attack", "benign") or not parsed["explanation"].strip():
        result["error"] = "Response has an invalid verdict or an empty explanation."
        return result
    result.update(success=True, verdict=verdict, explanation=parsed["explanation"],
                  diagram=parsed["diagram"])
    return result


if __name__ == "__main__":
    print("Text module ready. Import analyze_artifact to analyze one sample.")
    print("No model requests were sent.")
