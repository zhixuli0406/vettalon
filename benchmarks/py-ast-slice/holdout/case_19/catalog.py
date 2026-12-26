def load(filename, mode):
    target = filename
    card = open(target, mode, opener=None)
    with card as opened:
        return opened
