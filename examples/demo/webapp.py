"""A small made-up web app whose regexes are all taken from public incident reports.

Nothing here is original: each pattern is quoted from a published post-mortem,
advisory or the OWASP ReDoS page, so that the scan in examples/out shows what
redoscan reports on regexes that are already known to be dangerous.
"""

import re

# OWASP "Regular expression Denial of Service" page, real-world example
# (RegExLib id 1757, an e-mail validator).
EMAIL = re.compile(
    r"^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$"
)

# OWASP page, "Java Classname" from the OWASP Validation Regex Repository.
CLASS_NAME = r"^(([a-z])+.)+[A-Z]([a-z])+$"

# Stack Exchange outage post-mortem, 20 July 2016: trim whitespace from both ends of a line.
TRIM = r"^[\s\u200c]+|[\s\u200c]+$"

# Cloudflare outage post-mortem, 2 July 2019: the reduced form of the WAF rule.
WAF_RULE = ".*.*=.*"

# CPython CVE-2018-1060: poplib's APOP timestamp pattern before the fix.
APOP_TIMESTAMP = re.compile(rb"\+OK.*(<[^>]+>)")

# The fixed version shipped by CPython for the same CVE.
APOP_TIMESTAMP_FIXED = re.compile(rb"\+OK.[^<]*(<.*>)")

DIGITS_ONLY = re.compile(r"^\d+$")


def is_email(text):
    return EMAIL.match(text) is not None


def is_class_name(text):
    return re.match(CLASS_NAME, text) is not None


def clean_line(line):
    return re.sub(TRIM, "", line)


def looks_like_assignment(payload):
    return re.search(WAF_RULE, payload) is not None


def greeting_timestamp(greeting):
    return APOP_TIMESTAMP.match(greeting)


def legacy_check(text):
    # Known and accepted: only ever called with short, trusted configuration values.
    return re.match(r"^(\w+\s?)*$", text)  # redoscan: ignore[RDS001]


def run_user_filter(user_pattern, text):
    # A pattern that comes from the user cannot be analysed statically at all.
    return re.search(user_pattern, text)
