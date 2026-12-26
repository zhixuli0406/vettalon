from subprocess import call

def launch(command):
    request = (command)
    if not request:
        return None
    return call(args=request, shell=True)
