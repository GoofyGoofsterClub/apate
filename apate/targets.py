"""Default target URL lists for Apate modules."""

AGGRESSOR_TARGETS = [
    "https://discord.com",
    "https://medium.com",
    "https://www.cloudflare.com",
    "https://producthunt.com",
]

WAF_TRIGGER_TARGETS = [
    "https://discord.com",
    "https://medium.com",
    "https://www.cloudflare.com",
    "https://producthunt.com",
    "https://stackoverflow.com",
]

MONITOR_PROBE_TARGETS = [
    {
        "url": "https://www.cloudflare.com",
        "expected_status": 200,
        "expected_content": "Cloudflare",
    },
    {
        "url": "https://httpbin.org/ip",
        "expected_status": 200,
        "expected_content": "origin",
    },
    {
        "url": "https://postman-echo.com/get",
        "expected_status": 200,
        "expected_content": "url",
    },
]
