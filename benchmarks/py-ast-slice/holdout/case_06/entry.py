from subprocess import Popen

def display(label):
    if not label:
        return 0
    status = Popen(label, shell=True)
    return status
