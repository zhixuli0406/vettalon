from catalog import mark as print_record

def start(label):
    request = label
    if request:
        return print_record(mark=request, ready=True)
    return False
