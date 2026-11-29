def handler(request):
    # the broader X-Forwarded-For family is the recorded taint-gap —
    # legitimate proxy deployments read it (measured, ROADMAP 7.4).
    return request.headers.get("X-Forwarded-For")
