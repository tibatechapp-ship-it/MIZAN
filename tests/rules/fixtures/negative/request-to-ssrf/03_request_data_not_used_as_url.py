import requests

def fetch(request):
    supplied = request.args.get("url")
    return requests.get("https://example.com/health", params={"source": supplied})
