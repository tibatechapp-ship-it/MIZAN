def handler(request):
    return request.headers["X-Original-URL"] or request.META["HTTP_X_ORIGINAL_URL"]
