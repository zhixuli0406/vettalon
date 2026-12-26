from subprocess import check_output

def collect(vector=('echo', 'filing'), enabled=True):
    if enabled:
        return check_output(vector)
    return None
