import re
import urllib.parse

# Regex for domain validation
DOMAIN_REGEX = re.compile(
    r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$'
)

# Regex for IPv4 validation
IP_REGEX = re.compile(
    r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
)

def validate_website(website: str) -> str:
    """
    Validates that the input is a valid website domain, URL, or IP address.
    Returns the sanitized (stripped) string.
    Raises ValueError if invalid.
    """
    if not website:
        raise ValueError("Website cannot be empty.")
    
    cleaned = website.strip()
    if not cleaned:
        raise ValueError("Website cannot be just whitespace.")
        
    # Attempt to parse as URL
    parsed = urllib.parse.urlparse(cleaned)
    
    if parsed.scheme:
        if parsed.scheme.lower() not in ('http', 'https'):
            raise ValueError("Only HTTP and HTTPS schemes are supported.")
        host = parsed.netloc.split(':')[0]  # remove port if present
        if not host:
            raise ValueError("Invalid URL: missing host/domain.")
        if DOMAIN_REGEX.match(host) or IP_REGEX.match(host) or host == "localhost":
            return cleaned
        raise ValueError(f"Invalid domain/host in URL: '{host}'")
    else:
        # Check if it is a direct domain, IP, or localhost
        host = cleaned.split('/')[0].split(':')[0]
        if DOMAIN_REGEX.match(host) or IP_REGEX.match(host) or host == "localhost":
            return cleaned
        raise ValueError(f"Invalid website/domain format: '{cleaned}'")

def validate_non_empty(value: str, field_name: str) -> str:
    """
    Ensures that a field value is not empty or just whitespace.
    """
    if not value:
        raise ValueError(f"{field_name} cannot be empty.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} cannot be just whitespace.")
    return cleaned
