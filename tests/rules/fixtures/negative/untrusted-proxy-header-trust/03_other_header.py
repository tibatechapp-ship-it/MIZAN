def handler(request):
    return request.headers.get("X-Request-Id")
