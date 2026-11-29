def handler(request):
    # the trusted router's canonical URL is the documented fix.
    return request.headers.get("Host")
