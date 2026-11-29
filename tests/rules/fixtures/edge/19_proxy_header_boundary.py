def resolve_route(request):
    # CGI-style META key fires (untrusted-proxy-header-trust); the
    # canonical Host header and the bare mention below stay silent —
    # header-READ context is the measured trigger, mentions are not.
    legacy = request.META["HTTP_X_ORIGINAL_URL"]
    host = request.headers.get("Host")
    doc_names = ["X-Rewrite-URL"]
    return legacy, host, doc_names
