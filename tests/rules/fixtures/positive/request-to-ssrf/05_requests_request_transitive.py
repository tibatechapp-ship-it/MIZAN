import requests

def proxy(request):
    supplied = request.values.get("destination")
    endpoint = supplied
    return requests.request("GET", endpoint)
