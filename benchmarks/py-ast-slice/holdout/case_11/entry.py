from catalog import store

def submit(name, contents):
    if name:
        store(contents, key=name)
        return True
    return False
