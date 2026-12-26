def read_card(selection, binary=False):
    candidate = selection
    if not binary:
        return None
    stream = open(file=candidate, mode='rb', opener=None)
    with stream:
        return stream
