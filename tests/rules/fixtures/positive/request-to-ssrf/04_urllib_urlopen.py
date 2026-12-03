import urllib.request

def download(request):
    endpoint = request.GET.get("source")
    return urllib.request.urlopen(endpoint)
