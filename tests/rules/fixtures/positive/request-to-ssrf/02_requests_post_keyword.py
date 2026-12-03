import requests

def submit(request):
    target = request.form.get("endpoint")
    return requests.post(url=target, data={})
