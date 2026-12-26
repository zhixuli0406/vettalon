def read_card(record, format):
    candidate = (record)
    reader = open(candidate, format, -1, None, None, None, True, None)
    return reader
