import httpx

def proxy(request):
    return httpx.get(request.json["url"])
