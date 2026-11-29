def handler(request):
    return request.headers["X-Original-URL"]
