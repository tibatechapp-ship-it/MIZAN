import requests

def fetch(request):
    return requests.get("https://example.com/health")
