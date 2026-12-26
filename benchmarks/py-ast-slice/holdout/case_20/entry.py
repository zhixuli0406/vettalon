from subprocess import check_output

CARD = ('echo', 'archived')

def show(enabled):
    if not enabled:
        return None
    return check_output(CARD)
