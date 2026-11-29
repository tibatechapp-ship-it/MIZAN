def handler(request):
    return request.META.get("HTTP_X_ORIGINAL_URL")
