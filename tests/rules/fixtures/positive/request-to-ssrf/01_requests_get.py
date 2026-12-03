import requests

def fetch(request):
    target = request.args.get("url")
    return requests.get(target)
