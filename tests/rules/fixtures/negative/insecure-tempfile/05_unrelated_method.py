class TempfileAdapter:
    def mktemp(self):
        return self.allocate_reserved_name()

adapter = TempfileAdapter()
path = adapter.mktemp()
