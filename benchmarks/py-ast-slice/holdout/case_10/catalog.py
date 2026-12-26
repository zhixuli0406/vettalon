def read_record(mode, filename='card-index.txt'):
    if mode == 'r':
        return open(filename, mode, opener=None)
    return None
