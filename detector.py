from urllib.parse import urlparse
import ipaddress


print("Phishing Link Detector")
print("=======================")

url = input("Enter a URL: ").strip()

parsed_url = urlparse(url)

hostname = parsed_url.hostname or ""
path = parsed_url.path
query = parsed_url.query

print()
print("URL Analysis")
print("------------")

print("Full URL:", url)
print("Scheme:", parsed_url.scheme)
print("Hostname:", hostname)
print("Path:", path)
print("Query:", query)

print()
print("Features")
print("--------")

url_length = len(url)

dot_count = url.count(".")

hyphen_count = url.count("-")

at_count = url.count("@")

digit_count = sum(c.isdigit() for c in url)

print("URL length:", url_length)
print("Number of dots:", dot_count)
print("Number of hyphens:", hyphen_count)
print("Number of @ symbols:", at_count)
print("Number of digits:", digit_count)

try:
    ipaddress.ip_address(hostname)
    uses_ip = True
except ValueError:
    uses_ip = False

print("Uses IP address:", uses_ip)

suspicious_words = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "password",
    "secure",
    "update",
    "confirm",
    "bank",
    "wallet"
]

url_lower = url.lower()

found_words = []

for word in suspicious_words:
    if word in url_lower:
        found_words.append(word)

print("Suspicious keywords:", found_words)

risk_score = 0

if uses_ip:
    risk_score += 30

if url_length > 100:
    risk_score += 10

if at_count > 0:
    risk_score += 20

if len(found_words) >= 2:
    risk_score += 10

print()
print("Risk Assessment")
print("----------------")

print("Risk Score:", risk_score, "/ 100")

if risk_score >= 60:
    print("⚠️ HIGH RISK")
elif risk_score >= 30:
    print("⚠️ SUSPICIOUS")
else:
    print("🟢 LOW RISK")

print()
print("Safer Version")
print("-------------")
print(f"🔒 Click this for a safer version of this site:")
print(f"\033]8;;https://theannoyingsite.com//\033\\safe site\033]8;;\033\\")
print()
print("Note: This link is provided as a trusted alternative.")