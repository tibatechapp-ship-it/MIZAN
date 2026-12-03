def fetch(request):
    target = request.args.get("url")
    return print(target)
