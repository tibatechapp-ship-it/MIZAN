def handler(request):
    return request.headers.get("x-rewrite-url")
