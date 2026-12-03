class LocalCache:
    def get(self, key):
        return self.lookup(key)

def fetch(request, cache):
    target = request.args.get("key")
    return cache.get(target)
